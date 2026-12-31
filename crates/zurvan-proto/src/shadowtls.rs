use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use hkdf::hmac::{Hmac, Mac as _};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, ProxyStream, Result, SessionMeta,
    ZurvanError,
};
use zurvan_tls::{TlsClient, TlsClientOptions};

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APP_DATA: u8 = 0x17;
const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const SHADOWTLS_HMAC_LEN: usize = 4;
const SHADOWTLS_MAX_PAYLOAD: usize = 16_384 - SHADOWTLS_HMAC_LEN;

pub fn inject_shadowtls_client_hello_session_id(record: &[u8], password: &str) -> Result<Vec<u8>> {
    if record.len() < 44 || record[0] != TLS_RECORD_HANDSHAKE || record[5] != 0x01 {
        return Ok(record.to_vec());
    }
    let session_id_len_pos = 43;
    let session_id_len = usize::from(record[session_id_len_pos]);
    if session_id_len != 32 || record.len() < session_id_len_pos + 1 + 32 {
        return Ok(record.to_vec());
    }
    let mut out = record.to_vec();
    let sid_start = session_id_len_pos + 1;
    let hmac = ShadowTlsHmac::new(password, &[]);
    let tag = hmac.digest(&out[sid_start..sid_start + 28])?;
    out[sid_start + 28..sid_start + 32].copy_from_slice(&tag);
    Ok(out)
}

pub fn verify_shadowtls_client_hello_session_id(record: &[u8], password: &str) -> bool {
    if record.len() < 44 || record[0] != TLS_RECORD_HANDSHAKE || record[5] != 0x01 {
        return false;
    }
    let session_id_len_pos = 43;
    let session_id_len = usize::from(record[session_id_len_pos]);
    if session_id_len != 32 || record.len() < session_id_len_pos + 1 + 32 {
        return false;
    }
    let sid_start = session_id_len_pos + 1;
    let hmac = ShadowTlsHmac::new(password, &[]);
    match hmac.digest(&record[sid_start..sid_start + 28]) {
        Ok(expected) => {
            zurvan_crypto::constant_time_eq(&record[sid_start + 28..sid_start + 32], &expected)
        }
        Err(_) => false,
    }
}

pub fn extract_tls_server_hello_random(record: &[u8]) -> Option<[u8; 32]> {
    if record.len() < 43 || record[0] != TLS_RECORD_HANDSHAKE || record[5] != 0x02 {
        return None;
    }
    let mut random = [0_u8; 32];
    random.copy_from_slice(&record[11..43]);
    Some(random)
}

struct ShadowTlsHandshakeInterceptor<S> {
    inner: S,
    password: String,
    client_hello_done: bool,
    server_random: std::sync::Arc<std::sync::Mutex<Option<[u8; 32]>>>,
    server_rx_buf: Vec<u8>,
    pending_write: BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead
    for ShadowTlsHandshakeInterceptor<S>
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let newly_read = &buf.filled()[before..];
            if !newly_read.is_empty()
                && this.server_rx_buf.len() < 4096
                && this.server_random.lock().is_ok_and(|g| g.is_none())
            {
                let space = 4096 - this.server_rx_buf.len();
                this.server_rx_buf
                    .extend_from_slice(&newly_read[..newly_read.len().min(space)]);
                if let Some(rand32) = extract_tls_server_hello_random(&this.server_rx_buf)
                    && let Ok(mut slot) = this.server_random.lock()
                {
                    *slot = Some(rand32);
                }
            }
        }
        res
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite
    for ShadowTlsHandshakeInterceptor<S>
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.pending_write.is_empty() {
            let n =
                std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending_write))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS handshake write zero",
                )));
            }
            let _ = this.pending_write.split_to(n);
        }
        if !this.client_hello_done
            && buf.len() >= 44
            && buf[0] == TLS_RECORD_HANDSHAKE
            && buf[5] == 0x01
        {
            this.client_hello_done = true;
            if let Ok(patched) = inject_shadowtls_client_hello_session_id(buf, &this.password) {
                this.pending_write.extend_from_slice(&patched);
                while !this.pending_write.is_empty() {
                    match Pin::new(&mut this.inner).poll_write(cx, &this.pending_write) {
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending | Poll::Ready(Ok(0)) => break,
                        Poll::Ready(Ok(n)) => {
                            let _ = this.pending_write.split_to(n);
                        }
                    }
                }
                return Poll::Ready(Ok(buf.len()));
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.pending_write.is_empty() {
            let n =
                std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending_write))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS handshake flush zero",
                )));
            }
            let _ = this.pending_write.split_to(n);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream
    for ShadowTlsHandshakeInterceptor<S>
{
}

#[derive(Debug, Clone)]
pub struct ShadowTlsOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub version: u8,
    pub connect_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct ShadowTlsHmac {
    key: Vec<u8>,
}

impl ShadowTlsHmac {
    pub fn new(password: &str, salt: &[u8]) -> Self {
        let mut key = Vec::with_capacity(password.len() + salt.len());
        key.extend_from_slice(password.as_bytes());
        key.extend_from_slice(salt);
        Self { key }
    }

    pub fn digest(&self, payload: &[u8]) -> Result<[u8; SHADOWTLS_HMAC_LEN]> {
        type HmacSha1 = Hmac<Sha1>;
        let mut mac = HmacSha1::new_from_slice(&self.key)
            .map_err(|_| ZurvanError::Protocol("invalid ShadowTLS HMAC key".into()))?;
        mac.update(payload);
        let full = mac.finalize().into_bytes();
        let mut tag = [0_u8; SHADOWTLS_HMAC_LEN];
        tag.copy_from_slice(&full[..SHADOWTLS_HMAC_LEN]);
        Ok(tag)
    }

    pub fn encode_record(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let tag = self.digest(payload)?;
        let body_len = u16::try_from(SHADOWTLS_HMAC_LEN + payload.len())
            .map_err(|_| ZurvanError::Protocol("ShadowTLS record exceeds u16 length".into()))?;
        let mut out = Vec::with_capacity(5 + usize::from(body_len));
        out.push(TLS_RECORD_APP_DATA);
        out.extend_from_slice(&TLS_RECORD_VERSION);
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(payload);
        Ok(out)
    }

    pub fn verify_record_body<'a>(&self, body: &'a [u8]) -> Result<&'a [u8]> {
        if body.len() < SHADOWTLS_HMAC_LEN {
            return Err(ZurvanError::Protocol(
                "truncated ShadowTLS v3 record body".into(),
            ));
        }
        let (got_tag, payload) = body.split_at(SHADOWTLS_HMAC_LEN);
        let expected = self.digest(payload)?;
        if !zurvan_crypto::constant_time_eq(got_tag, &expected) {
            return Err(ZurvanError::Protocol(
                "ShadowTLS v3 record HMAC verification failed".into(),
            ));
        }
        Ok(payload)
    }
}

#[derive(Debug)]
pub struct ShadowTlsStream<S> {
    inner: S,
    hmac: ShadowTlsHmac,
    raw_read_buf: BytesMut,
    read_buf: BytesMut,
    write_buf: BytesMut,
    pending_write_plain: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ShadowTlsStream<S> {
    pub fn new(inner: S, hmac: ShadowTlsHmac) -> Self {
        Self {
            inner,
            hmac,
            raw_read_buf: BytesMut::with_capacity(4096),
            read_buf: BytesMut::new(),
            write_buf: BytesMut::new(),
            pending_write_plain: 0,
        }
    }

    pub async fn read_record(&mut self) -> Result<Vec<u8>> {
        let mut hdr = [0_u8; 5];
        self.inner
            .read_exact(&mut hdr)
            .await
            .map_err(ZurvanError::Io)?;
        if hdr[0] != TLS_RECORD_APP_DATA {
            return Err(ZurvanError::Protocol(format!(
                "unexpected ShadowTLS record type: {:#x}",
                hdr[0]
            )));
        }
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        self.inner
            .read_exact(&mut body)
            .await
            .map_err(ZurvanError::Io)?;
        let payload = self.hmac.verify_record_body(&body)?;
        Ok(payload.to_vec())
    }

    pub async fn write_record(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(SHADOWTLS_MAX_PAYLOAD) {
            let rec = self.hmac.encode_record(chunk)?;
            self.inner.write_all(&rec).await.map_err(ZurvanError::Io)?;
        }
        self.inner.flush().await.map_err(ZurvanError::Io)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let take = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf.split_to(take));
                return Poll::Ready(Ok(()));
            }
            while this.raw_read_buf.len() >= 5 {
                let rec_type = this.raw_read_buf[0];
                let body_len = usize::from(u16::from_be_bytes([
                    this.raw_read_buf[3],
                    this.raw_read_buf[4],
                ]));
                if this.raw_read_buf.len() < 5 + body_len {
                    break;
                }
                let rec = this.raw_read_buf.split_to(5 + body_len);
                if rec_type != TLS_RECORD_APP_DATA {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected ShadowTLS record type: {rec_type:#x}"),
                    )));
                }
                let payload = this
                    .hmac
                    .verify_record_body(&rec[5..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                this.read_buf.extend_from_slice(payload);
            }
            if !this.read_buf.is_empty() {
                continue;
            }
            let mut tmp = [0_u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_buf.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(SHADOWTLS_MAX_PAYLOAD);
            let rec = this
                .hmac
                .encode_record(&buf[..take])
                .map_err(|e| io::Error::other(e.to_string()))?;
            this.write_buf.put_slice(&rec);
            this.pending_write_plain = take;
        }
        while !this.write_buf.is_empty() {
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS write zero",
                )));
            }
            let _ = this.write_buf.split_to(n);
        }
        let written = this.pending_write_plain;
        this.pending_write_plain = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS write zero",
                )));
            }
            let _ = this.write_buf.split_to(n);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for ShadowTlsStream<S> {}

pub struct ShadowTlsOutbound {
    config: ShadowTlsOutboundConfig,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for ShadowTlsOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish()
    }
}

impl ShadowTlsOutbound {
    pub const fn new(config: ShadowTlsOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: std::sync::Arc<dyn zurvan_common::Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }
}

impl Outbound for ShadowTlsOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            if !matches!(self.config.version, 2 | 3) {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported ShadowTLS version: {} (expected 2 or 3)",
                    self.config.version
                )));
            }
            let tcp = crate::dial_tcp_or_detour(
                self.dialer.as_ref(),
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let server_random = std::sync::Arc::new(std::sync::Mutex::new(None));
            let interceptor = ShadowTlsHandshakeInterceptor {
                inner: tcp,
                password: self.config.password.clone(),
                client_hello_done: false,
                server_random: std::sync::Arc::clone(&server_random),
                server_rx_buf: Vec::new(),
                pending_write: BytesMut::new(),
            };
            let tls_client = TlsClient::new(TlsClientOptions {
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                ..TlsClientOptions::default()
            })?;
            let tls_stream = tls_client.connect(interceptor, &self.config.sni).await?;
            let (interceptor, _conn) = tls_stream.0.into_inner();
            let raw_tcp = interceptor.inner;
            let salt = server_random
                .lock()
                .ok()
                .and_then(|g| *g)
                .map_or_else(|| self.config.sni.as_bytes().to_vec(), |r| r.to_vec());
            let hmac = ShadowTlsHmac::new(&self.config.password, &salt);
            Ok(Box::new(ShadowTlsStream::new(raw_tcp, hmac)) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "ShadowTLS v3 is a TCP transport wrapper; chain a UDP-capable protocol via detour"
                    .into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct ShadowTlsInboundConfig {
    pub tag: String,
    pub bind_addr: std::net::SocketAddr,
    pub version: u8,
    pub handshake_server: String,
    pub handshake_port: u16,
    pub passwords: Vec<String>,
    pub detour_target: Option<zurvan_common::Address>,
}

pub struct ShadowTlsInbound {
    config: ShadowTlsInboundConfig,
    users: std::sync::Arc<dashmap::DashMap<String, String>>,
    handler: std::sync::Arc<dyn crate::inbound::SessionHandler>,
}

impl std::fmt::Debug for ShadowTlsInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .field("version", &self.config.version)
            .finish_non_exhaustive()
    }
}

impl ShadowTlsInbound {
    pub fn new(
        config: ShadowTlsInboundConfig,
        handler: std::sync::Arc<dyn crate::inbound::SessionHandler>,
    ) -> Self {
        let map = std::sync::Arc::new(dashmap::DashMap::new());
        for (i, pw) in config.passwords.iter().enumerate() {
            map.insert(format!("shadowtls-user-{i}"), pw.clone());
        }
        Self {
            config,
            users: map,
            handler,
        }
    }

    pub fn users_handle(&self) -> std::sync::Arc<dashmap::DashMap<String, String>> {
        std::sync::Arc::clone(&self.users)
    }
}

async fn read_full_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0_u8; 5];
    reader.read_exact(&mut hdr).await.map_err(ZurvanError::Io)?;
    let body_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if body_len > 65_535 {
        return Err(ZurvanError::Protocol("TLS record exceeds limit".into()));
    }
    let mut rec = Vec::with_capacity(5 + body_len);
    rec.extend_from_slice(&hdr);
    if body_len > 0 {
        let mut body = vec![0_u8; body_len];
        reader
            .read_exact(&mut body)
            .await
            .map_err(ZurvanError::Io)?;
        rec.extend_from_slice(&body);
    }
    Ok(rec)
}

impl zurvan_common::Inbound for ShadowTlsInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: tokio_util::sync::CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if !matches!(self.config.version, 2 | 3) {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported ShadowTLS inbound version: {} (expected 2 or 3)",
                    self.config.version
                )));
            }
            let listener = tokio::net::TcpListener::bind(self.config.bind_addr).await?;
            tracing::info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                version = self.config.version,
                "ShadowTLS inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (mut client, peer) = res?;
                        let cfg = self.config.clone();
                        let users = std::sync::Arc::clone(&self.users);
                        let handler = std::sync::Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(ch) = read_full_tls_record(&mut client).await else { return };
                            let matched_user = users.iter().find_map(|e| {
                                verify_shadowtls_client_hello_session_id(&ch, e.value())
                                    .then(|| (e.key().clone(), e.value().clone()))
                            });
                            let Ok(mut decoy) = zurvan_net::connect_tcp_host(
                                &cfg.handshake_server,
                                cfg.handshake_port,
                                Duration::from_secs(10),
                            )
                            .await
                            else {
                                return;
                            };
                            if decoy.write_all(&ch).await.is_err() {
                                return;
                            }
                            if let Some((user_id, password)) = matched_user {
                                let mut server_random: Option<[u8; 32]> = None;
                                let mut decoy_buf = Vec::new();
                                let first_app_record: Vec<u8> = loop {
                                    tokio::select! {
                                        biased;
                                        () = conn_cancel.cancelled() => return,
                                        d_rec = read_full_tls_record(&mut decoy) => {
                                            let Ok(rec) = d_rec else { return };
                                            if server_random.is_none() {
                                                if decoy_buf.len() < 4096 {
                                                    let space = 4096 - decoy_buf.len();
                                                    decoy_buf.extend_from_slice(&rec[..rec.len().min(space)]);
                                                }
                                                server_random = extract_tls_server_hello_random(&decoy_buf);
                                            }
                                            if client.write_all(&rec).await.is_err() {
                                                return;
                                            }
                                        }
                                        c_rec = read_full_tls_record(&mut client) => {
                                            let Ok(rec) = c_rec else { return };
                                            if rec[0] == TLS_RECORD_APP_DATA
                                                && let Some(ref sr) = server_random
                                            {
                                                let candidate_hmac = ShadowTlsHmac::new(&password, sr);
                                                if candidate_hmac.verify_record_body(&rec[5..]).is_ok() {
                                                    break rec;
                                                }
                                            }
                                            if decoy.write_all(&rec).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                };
                                drop(decoy);
                                let salt = server_random
                                    .map_or_else(|| cfg.handshake_server.as_bytes().to_vec(), |r| r.to_vec());
                                let hmac = ShadowTlsHmac::new(&password, &salt);
                                let prefixed = crate::inbound::PrefixedStream::new(first_app_record, client);
                                let wrapped = ShadowTlsStream::new(prefixed, hmac);
                                let dest = cfg.detour_target.unwrap_or_else(|| {
                                    zurvan_common::Address::from_domain(
                                        cfg.handshake_server.clone(),
                                        cfg.handshake_port,
                                    )
                                });
                                let meta = SessionMeta::new(
                                    zurvan_common::Network::Tcp,
                                    peer,
                                    dest,
                                    cfg.tag.as_str(),
                                )
                                .with_user(user_id);
                                if let Err(err) = handler.handle_tcp(meta, Box::new(wrapped), conn_cancel).await {
                                    tracing::debug!(tag = %cfg.tag, %peer, error = %err, "ShadowTLS session ended");
                                }
                            } else {
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut decoy).await;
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
mod tests {
    use super::*;

    #[test]
    fn shadowtls_v3_record_hmac_roundtrip_and_tamper_rejection() {
        let hmac = ShadowTlsHmac::new("s3cr3t-pass", b"server-random-32-bytes");
        let rec = hmac.encode_record(b"hello-shadowtls-v3").unwrap();
        assert_eq!(rec[0], TLS_RECORD_APP_DATA);
        assert_eq!(&rec[1..3], &TLS_RECORD_VERSION);
        let body = &rec[5..];
        assert_eq!(
            hmac.verify_record_body(body).unwrap(),
            b"hello-shadowtls-v3"
        );

        let mut tampered = body.to_vec();
        tampered[0] ^= 0xFF;
        assert!(hmac.verify_record_body(&tampered).is_err());
    }
}
