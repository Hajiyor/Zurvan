use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Inbound, Network, Outbound,
    ProxyStream, Result, SessionMeta, ZurvanError,
};
use zurvan_crypto::constant_time_eq;

use crate::dial_tcp_or_detour;
use crate::inbound::SessionHandler;

pub const NAIVE_PADDING_HEADER: &str = "padding";
pub const NAIVE_PADDING_TYPE_HEADER: &str = "padding-type-request";
pub const NAIVE_PADDING_TYPE_RESPONSE: &str = "padding-type-reply";

pub fn generate_naive_padding_header_value() -> String {
    let mut raw = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let mut out = String::with_capacity(32);
    for b in raw {
        let idx = (b % 64) as usize;
        let ch = match idx {
            0..=25 => (b'a' + idx as u8) as char,
            26..=51 => (b'A' + (idx - 26) as u8) as char,
            52..=61 => (b'0' + (idx - 52) as u8) as char,
            62 => '-',
            _ => '_',
        };
        out.push(ch);
    }
    out
}

pub fn encode_naive_padded_frame(payload: &[u8], pad_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + payload.len() + usize::from(pad_len));
    let len_u16 = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.push(pad_len);
    out.extend_from_slice(&payload[..usize::from(len_u16)]);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + usize::from(pad_len), 0);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut out[start..]);
    }
    out
}

pub fn decode_naive_padded_frame(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 3 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let pad_len = usize::from(buf[2]);
    let total = 3 + payload_len + pad_len;
    if buf.len() < total {
        return None;
    }
    Some((buf[3..3 + payload_len].to_vec(), total))
}

#[derive(Debug, Clone)]
pub struct NaiveOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub padding: bool,
    pub connect_timeout: Duration,
}

pub struct NaiveOutbound {
    config: NaiveOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for NaiveOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .field("server_port", &self.config.server_port)
            .finish_non_exhaustive()
    }
}

impl NaiveOutbound {
    pub const fn new(config: NaiveOutboundConfig) -> Self {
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

pub struct NaiveH2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    decoded_buf: BytesMut,
    write_buf: Bytes,
    pending_write_plain: usize,
    padding: bool,
    padded_reads_left: u8,
    padded_writes_left: u8,
}

impl std::fmt::Debug for NaiveH2Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveH2Stream")
            .field("padding", &self.padding)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for NaiveH2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded_buf.is_empty() {
                let take = this.decoded_buf.len().min(buf.remaining());
                buf.put_slice(&this.decoded_buf.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.padding && this.padded_reads_left > 0 {
                if let Some((plain, consumed)) = decode_naive_padded_frame(&this.read_buf) {
                    let _ = this.read_buf.split_to(consumed);
                    this.padded_reads_left -= 1;
                    this.decoded_buf.extend_from_slice(&plain);
                    continue;
                }
            } else if !this.read_buf.is_empty() {
                let take = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf.split_to(take));
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    this.read_buf.extend_from_slice(&chunk);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NaiveH2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.write_buf.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(16384);
            let payload = if this.padding && this.padded_writes_left > 0 {
                this.padded_writes_left -= 1;
                let mut r = [0_u8; 1];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut r);
                let pad = r[0];
                Bytes::from(encode_naive_padded_frame(&buf[..take], pad))
            } else {
                Bytes::copy_from_slice(&buf[..take])
            };
            this.write_buf = payload;
            this.pending_write_plain = take;
        }
        while !this.write_buf.is_empty() {
            this.send.reserve_capacity(this.write_buf.len());
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "Naive H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let send_now = cap.min(this.write_buf.len());
                    let chunk = this.write_buf.split_to(send_now);
                    this.send
                        .send_data(chunk, false)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                }
            }
        }
        let written = this.pending_write_plain;
        this.pending_write_plain = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            this.send.reserve_capacity(this.write_buf.len());
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "Naive H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let send_now = cap.min(this.write_buf.len());
                    let chunk = this.write_buf.split_to(send_now);
                    this.send
                        .send_data(chunk, false)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for NaiveH2Stream {}

impl Outbound for NaiveOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let tcp = dial_tcp_or_detour(
                self.dialer.as_ref(),
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions {
                alpn: vec![b"h2".to_vec()],
            })
            .with_insecure(self.config.insecure);
            let tls = tokio::time::timeout(
                self.config.connect_timeout,
                utls.connect(tcp, &self.config.sni),
            )
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "naive_tls",
                duration: self.config.connect_timeout,
            })??;
            let (client, conn) = h2::client::handshake(tls)
                .await
                .map_err(|e| ZurvanError::Protocol(format!("Naive H2 handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut ready = client
                .ready()
                .await
                .map_err(|e| ZurvanError::Protocol(format!("Naive H2 ready: {e}")))?;
            let authority = meta.destination.to_string();
            let mut req_builder = http::Request::builder()
                .method("CONNECT")
                .uri(&authority)
                .header(NAIVE_PADDING_HEADER, generate_naive_padding_header_value());
            if self.config.padding {
                req_builder = req_builder.header(NAIVE_PADDING_TYPE_HEADER, "1");
            }
            if !self.config.username.is_empty() || !self.config.password.is_empty() {
                let creds =
                    STANDARD.encode(format!("{}:{}", self.config.username, self.config.password));
                req_builder = req_builder.header("proxy-authorization", format!("Basic {creds}"));
            }
            let req = req_builder
                .body(())
                .map_err(|e| ZurvanError::Protocol(format!("Naive request build: {e}")))?;
            let (resp_fut, send) = ready
                .send_request(req, false)
                .map_err(|e| ZurvanError::Protocol(format!("Naive send_request: {e}")))?;
            let resp = resp_fut
                .await
                .map_err(|e| ZurvanError::Protocol(format!("Naive response: {e}")))?;
            if resp.status() != http::StatusCode::OK {
                return Err(ZurvanError::Protocol(format!(
                    "Naive CONNECT rejected: {}",
                    resp.status()
                )));
            }
            let use_padding = self.config.padding
                && resp
                    .headers()
                    .get(NAIVE_PADDING_TYPE_RESPONSE)
                    .and_then(|v| v.to_str().ok())
                    == Some("1");
            Ok(Box::new(NaiveH2Stream {
                send,
                recv: resp.into_body(),
                read_buf: BytesMut::new(),
                decoded_buf: BytesMut::new(),
                write_buf: Bytes::new(),
                pending_write_plain: 0,
                padding: use_padding,
                padded_reads_left: if use_padding { 8 } else { 0 },
                padded_writes_left: if use_padding { 8 } else { 0 },
            }) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "NaiveProxy does not support native UDP relay".into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct NaiveInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub users: Vec<(String, String)>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

pub struct NaiveInbound {
    config: NaiveInboundConfig,
    users: Arc<dashmap::DashMap<String, String>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for NaiveInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl NaiveInbound {
    pub fn new(config: NaiveInboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        let map = Arc::new(dashmap::DashMap::new());
        for (u, p) in &config.users {
            map.insert(u.clone(), p.clone());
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

impl Inbound for NaiveInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.config.bind_addr).await?;
            let ck = zurvan_tls::load_certified_key_from_pem(
                &self.config.cert_pem,
                &self.config.key_pem,
            )?;
            let tls_server = Arc::new(zurvan_tls::TlsServer::new(
                zurvan_tls::SniCertResolver::new(Some(ck), std::collections::HashMap::new()),
                zurvan_tls::TlsServerOptions {
                    alpn: vec![b"h2".to_vec()],
                    ..zurvan_tls::TlsServerOptions::default()
                },
            )?);
            info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                "NaiveProxy H2 inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (tcp, peer) = res?;
                        let acceptor = Arc::clone(&tls_server);
                        let users = Arc::clone(&self.users);
                        let handler = Arc::clone(&self.handler);
                        let tag = self.config.tag.clone();
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                if req.method() != http::Method::CONNECT {
                                    let r = http::Response::builder().status(405).body(()).ok();
                                    if let Some(resp) = r {
                                        let _ = respond.send_response(resp, true);
                                    }
                                    continue;
                                }
                                let mut authed_user: Option<String> = None;
                                if !users.is_empty() {
                                    authed_user = req
                                        .headers()
                                        .get("proxy-authorization")
                                        .and_then(|v| v.to_str().ok())
                                        .and_then(|s| s.strip_prefix("Basic "))
                                        .and_then(|b64| STANDARD.decode(b64).ok())
                                        .and_then(|raw| String::from_utf8(raw).ok())
                                        .and_then(|pair| {
                                            let mut matched = None;
                                            for e in users.iter() {
                                                let expected = format!("{}:{}", e.key(), e.value());
                                                if constant_time_eq(pair.as_bytes(), expected.as_bytes()) {
                                                    matched = Some(e.key().clone());
                                                }
                                            }
                                            matched
                                        });
                                    if authed_user.is_none() {
                                        let r = http::Response::builder().status(407).body(()).ok();
                                        if let Some(resp) = r {
                                            let _ = respond.send_response(resp, true);
                                        }
                                        continue;
                                    }
                                }
                                let dest_str = req.uri().to_string();
                                let Ok(dest) = dest_str.parse::<Address>() else { continue };
                                let want_pad = req
                                    .headers()
                                    .get(NAIVE_PADDING_TYPE_HEADER)
                                    .and_then(|v| v.to_str().ok())
                                    == Some("1");
                                let mut resp_b = http::Response::builder()
                                    .status(200)
                                    .header(NAIVE_PADDING_HEADER, generate_naive_padding_header_value());
                                if want_pad {
                                    resp_b = resp_b.header(NAIVE_PADDING_TYPE_RESPONSE, "1");
                                }
                                let Ok(resp) = resp_b.body(()) else { continue };
                                let Ok(send) = respond.send_response(resp, false) else { continue };
                                let stream = NaiveH2Stream {
                                    send,
                                    recv: req.into_body(),
                                    read_buf: BytesMut::new(),
                                    decoded_buf: BytesMut::new(),
                                    write_buf: Bytes::new(),
                                    pending_write_plain: 0,
                                    padding: want_pad,
                                    padded_reads_left: if want_pad { 8 } else { 0 },
                                    padded_writes_left: if want_pad { 8 } else { 0 },
                                };
                                let h = Arc::clone(&handler);
                                let c = conn_cancel.clone();
                                let tag_s = tag.clone();
                                let mut meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                                if let Some(u) = authed_user {
                                    meta = meta.with_user(u);
                                }
                                tokio::spawn(async move {
                                    if let Err(err) = h.handle_tcp(meta, Box::new(stream), c).await {
                                        debug!(tag = %tag_s, %peer, error = %err, "Naive session ended");
                                    }
                                });
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
pub async fn naive_padding_roundtrip_helper<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let frame = encode_naive_padded_frame(data, 7);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let mut buf = vec![0_u8; frame.len()];
    stream.read_exact(&mut buf).await?;
    decode_naive_padded_frame(&buf)
        .map(|(p, _)| p)
        .ok_or_else(|| ZurvanError::Protocol("invalid naive padded frame".into()))
}
