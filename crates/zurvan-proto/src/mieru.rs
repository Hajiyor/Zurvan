use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use chacha20poly1305::aead::{Aead as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Inbound, Network, Outbound,
    ProxyStream, Result, SessionMeta, ZurvanError,
};
use zurvan_crypto::hkdf_sha256;

use crate::dial_tcp_or_detour;
use crate::inbound::SessionHandler;

pub fn derive_mieru_key(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"mieru-v1:");
    h.update(username.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    let mut key = [0_u8; 32];
    key.copy_from_slice(&h.finalize());
    key
}

pub fn derive_mieru_session_keys(
    master_key: &[u8; 32],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
) -> Result<([u8; 32], [u8; 32])> {
    let mut salt = [0_u8; 32];
    salt[..16].copy_from_slice(client_nonce);
    salt[16..32].copy_from_slice(server_nonce);
    let mut c2s = [0_u8; 32];
    let mut s2c = [0_u8; 32];
    hkdf_sha256(&salt, master_key, b"mieru-v1-c2s", &mut c2s)?;
    hkdf_sha256(&salt, master_key, b"mieru-v1-s2c", &mut s2c)?;
    Ok((c2s, s2c))
}

pub struct MieruStream<S> {
    inner: S,
    rx_cipher: ChaCha20Poly1305,
    tx_cipher: ChaCha20Poly1305,
    rx_nonce: u64,
    tx_nonce: u64,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
    mtu: usize,
}

impl<S> std::fmt::Debug for MieruStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MieruStream")
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl<S> MieruStream<S> {
    pub fn new(inner: S, key: [u8; 32], mtu: usize) -> Self {
        Self::with_directional_keys(inner, key, key, mtu)
    }

    pub fn with_directional_keys(inner: S, tx_key: [u8; 32], rx_key: [u8; 32], mtu: usize) -> Self {
        Self {
            inner,
            rx_cipher: ChaCha20Poly1305::new(&rx_key.into()),
            tx_cipher: ChaCha20Poly1305::new(&tx_key.into()),
            rx_nonce: 0,
            tx_nonce: 0,
            read_raw: BytesMut::with_capacity(4096),
            read_plain: BytesMut::new(),
            write_buf: BytesMut::new(),
            mtu: mtu.clamp(512, 16384),
        }
    }

    fn nonce_bytes(counter: u64) -> [u8; 12] {
        let mut n = [0_u8; 12];
        n[4..12].copy_from_slice(&counter.to_be_bytes());
        n
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MieruStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let take = this.read_plain.len().min(buf.remaining());
                buf.put_slice(&this.read_plain.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.read_raw.len() >= 2 {
                let frame_len = usize::from(u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]));
                if this.read_raw.len() >= 2 + frame_len {
                    let _ = this.read_raw.split_to(2);
                    let ct = this.read_raw.split_to(frame_len);
                    let nonce = Self::nonce_bytes(this.rx_nonce);
                    this.rx_nonce = this.rx_nonce.wrapping_add(1);
                    let plain = this
                        .rx_cipher
                        .decrypt(Nonce::from_slice(&nonce), ct.as_ref())
                        .map_err(|_| std::io::Error::other("mieru AEAD decrypt failed"))?;
                    this.read_plain.extend_from_slice(&plain);
                    continue;
                }
            }
            let mut tmp = [0_u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(rb.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MieruStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "mieru write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let take = buf.len().min(this.mtu);
        let nonce = Self::nonce_bytes(this.tx_nonce);
        this.tx_nonce = this.tx_nonce.wrapping_add(1);
        let ct = this
            .tx_cipher
            .encrypt(Nonce::from_slice(&nonce), &buf[..take])
            .map_err(|_| std::io::Error::other("mieru AEAD encrypt failed"))?;
        this.write_buf.put_u16(ct.len() as u16);
        this.write_buf.put_slice(&ct);
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "mieru flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for MieruStream<S> {}

#[derive(Debug, Clone)]
pub struct MieruOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub mtu: usize,
    pub connect_timeout: Duration,
}

pub struct MieruOutbound {
    config: MieruOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for MieruOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MieruOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .finish_non_exhaustive()
    }
}

impl MieruOutbound {
    pub const fn new(config: MieruOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }
}

impl Outbound for MieruOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let mut tcp = dial_tcp_or_detour(
                self.dialer.as_ref(),
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let master_key = derive_mieru_key(&self.config.username, &self.config.password);
            let mut client_nonce = [0_u8; 16];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut client_nonce);
            tcp.write_all(&client_nonce).await?;
            tcp.flush().await?;
            let mut server_nonce = [0_u8; 16];
            tcp.read_exact(&mut server_nonce).await?;
            let (tx_key, rx_key) =
                derive_mieru_session_keys(&master_key, &client_nonce, &server_nonce)?;
            let mut stream = MieruStream::with_directional_keys(tcp, tx_key, rx_key, self.config.mtu);
            let dest_s = meta.destination.to_string();
            let dest_len = u16::try_from(dest_s.len())
                .map_err(|_| ZurvanError::InvalidAddress("Mieru destination too long".into()))?;
            let mut req = Vec::with_capacity(2 + dest_s.len());
            req.extend_from_slice(&dest_len.to_be_bytes());
            req.extend_from_slice(dest_s.as_bytes());
            stream.write_all(&req).await?;
            stream.flush().await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "Mieru UDP relay requires UDP transport mode".into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct MieruInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub mtu: usize,
}

pub struct MieruInbound {
    config: MieruInboundConfig,
    users: Arc<dashmap::DashMap<String, String>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for MieruInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MieruInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl MieruInbound {
    pub fn new(config: MieruInboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        let map = Arc::new(dashmap::DashMap::new());
        if !config.username.is_empty() {
            map.insert(config.username.clone(), config.password.clone());
        }
        Self {
            config,
            users: map,
            handler,
        }
    }

    pub fn users_handle(&self) -> Arc<dashmap::DashMap<String, String>> {
        Arc::clone(&self.users)
    }
}

impl Inbound for MieruInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.config.bind_addr).await?;
            let key = derive_mieru_key(&self.config.username, &self.config.password);
            info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                "Mieru inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (mut tcp, peer) = res?;
                        let mtu = self.config.mtu;
                        let users_ref = Arc::clone(&self.users);
                        let handler = Arc::clone(&self.handler);
                        let tag = self.config.tag.clone();
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let mut client_nonce = [0_u8; 16];
                            if tcp.read_exact(&mut client_nonce).await.is_err() {
                                return;
                            }
                            let mut server_nonce = [0_u8; 16];
                            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_nonce);
                            if tcp.write_all(&server_nonce).await.is_err()
                                || tcp.flush().await.is_err()
                            {
                                return;
                            }
                            let mut frame_hdr = [0_u8; 2];
                            if tcp.read_exact(&mut frame_hdr).await.is_err() {
                                return;
                            }
                            let frame_len = usize::from(u16::from_be_bytes(frame_hdr));
                            if !(16..=32_768).contains(&frame_len) {
                                return;
                            }
                            let mut ct = vec![0_u8; frame_len];
                            if tcp.read_exact(&mut ct).await.is_err() {
                                return;
                            }
                            let nonce0 = MieruStream::<tokio::net::TcpStream>::nonce_bytes(0);
                            let mut matched: Option<(String, [u8; 32], [u8; 32])> = None;
                            for entry in users_ref.iter() {
                                let mk = derive_mieru_key(entry.key(), entry.value());
                                let Ok((c2s, s2c)) =
                                    derive_mieru_session_keys(&mk, &client_nonce, &server_nonce)
                                else {
                                    continue;
                                };
                                let cipher = ChaCha20Poly1305::new((&c2s).into());
                                if cipher.decrypt(Nonce::from_slice(&nonce0), ct.as_slice()).is_ok() {
                                    matched = Some((entry.key().clone(), c2s, s2c));
                                    break;
                                }
                            }
                            if matched.is_none()
                                && let Ok((c2s, s2c)) =
                                    derive_mieru_session_keys(&key, &client_nonce, &server_nonce)
                            {
                                let cipher = ChaCha20Poly1305::new((&c2s).into());
                                if cipher.decrypt(Nonce::from_slice(&nonce0), ct.as_slice()).is_ok() {
                                    matched = Some(("default".to_owned(), c2s, s2c));
                                }
                            }
                            let Some((user_name, rx_key, tx_key)) = matched else {
                                return;
                            };
                            let mut prefix = Vec::with_capacity(2 + frame_len);
                            prefix.extend_from_slice(&frame_hdr);
                            prefix.extend_from_slice(&ct);
                            let prefixed = crate::inbound::PrefixedStream::new(prefix, tcp);
                            let mut stream =
                                MieruStream::with_directional_keys(prefixed, tx_key, rx_key, mtu);
                            let mut len_b = [0_u8; 2];
                            if stream.read_exact(&mut len_b).await.is_err() {
                                return;
                            }
                            let mut dest_b = vec![0_u8; usize::from(u16::from_be_bytes(len_b))];
                            if stream.read_exact(&mut dest_b).await.is_err() {
                                return;
                            }
                            let dest_str = String::from_utf8_lossy(&dest_b);
                            let Ok(dest) = dest_str.parse::<Address>() else { return };
                            let mut meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                            meta.user_id = Some(user_name.into());
                            if let Err(err) = handler.handle_tcp(meta, Box::new(stream), conn_cancel).await {
                                debug!(tag = %tag, %peer, error = %err, "Mieru session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
