pub mod http;
pub mod mixed;
pub mod socks5;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, ProxyStream, RelayConfig, Result,
    SessionMeta, TrafficCounters, copy_bidirectional_pooled,
};

pub use http::HttpInbound;
pub use mixed::MixedInbound;
pub use socks5::{Socks5Inbound, decode_socks5_udp_packet, encode_socks5_udp_packet};

#[derive(Debug, Clone, Default)]
pub struct AuthStore {
    users: Arc<dashmap::DashMap<String, String>>,
}

impl AuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, username: impl Into<String>, password: impl Into<String>) {
        self.insert_live(username, password);
    }

    pub fn insert_live(&self, username: impl Into<String>, password: impl Into<String>) {
        self.users.insert(username.into(), password.into());
    }

    pub fn remove(&self, username: &str) -> bool {
        self.users.remove(username).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    pub fn verify(&self, username: &str, password: &str) -> bool {
        let Some(expected) = self.users.get(username) else {
            return false;
        };
        expected
            .value()
            .as_bytes()
            .ct_eq(password.as_bytes())
            .into()
    }
}

#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: impl Into<Bytes>, inner: S) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }

    pub fn prefix_drained(&self) -> bool {
        self.prefix.is_empty()
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for PrefixedStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.prefix.is_empty() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        if self.prefix.is_empty() {
            self.inner.as_tcp_stream()
        } else {
            None
        }
    }
}

pub trait SessionHandler: Send + Sync + 'static {
    fn handle_tcp(
        &self,
        meta: SessionMeta,
        stream: BoxedStream,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>>;

    fn handle_udp(
        &self,
        meta: SessionMeta,
        client_pkt: BoxedPacketConn,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>>;
}

pub struct OutboundDispatcher {
    outbound: Arc<dyn Outbound>,
    relay_config: RelayConfig,
}

impl std::fmt::Debug for OutboundDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundDispatcher")
            .field("outbound", &self.outbound.tag())
            .finish_non_exhaustive()
    }
}

impl OutboundDispatcher {
    pub fn new(outbound: Arc<dyn Outbound>) -> Self {
        Self {
            outbound,
            relay_config: RelayConfig::default(),
        }
    }
}

impl SessionHandler for OutboundDispatcher {
    fn handle_tcp(
        &self,
        meta: SessionMeta,
        mut inbound_stream: BoxedStream,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut outbound_stream = self.outbound.dial_tcp(&meta).await?;
            let counters = TrafficCounters::new();
            let _ = copy_bidirectional_pooled(
                &mut inbound_stream,
                &mut outbound_stream,
                &counters,
                &cancel,
                self.relay_config,
            )
            .await?;
            Ok(())
        })
    }

    fn handle_udp(
        &self,
        meta: SessionMeta,
        client_pkt: BoxedPacketConn,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let outbound_pkt = self.outbound.dial_udp(&meta).await?;
            let mut up_buf = vec![0_u8; 65_535];
            let mut down_buf = vec![0_u8; 65_535];

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = client_pkt.recv_from(&mut up_buf) => {
                        let (n, target) = res?;
                        let _ = outbound_pkt.send_to(&up_buf[..n], &target).await?;
                    }
                    res = outbound_pkt.recv_from(&mut down_buf) => {
                        let (n, src) = res?;
                        let _ = client_pkt.send_to(&down_buf[..n], &src).await?;
                    }
                }
            }
            Ok(())
        })
    }
}
