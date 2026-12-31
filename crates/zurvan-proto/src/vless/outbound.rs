use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Outbound, PacketConn, ProxyStream, Result,
    SessionMeta, ZurvanError,
};
use zurvan_tls::{
    BrowserProfile, RealityClient, RealityClientConfig, TlsDirectBypass, UtlsClient,
    UtlsClientOptions, parse_short_id_hex,
};
use zurvan_transport::{
    AdaptivePaddingProfile, GrpcH2Stream, HttpUpgradeConfig, TcpHttpHeaderConfig,
    TcpHttpHeaderStream, WsConfig, WsStream, XhttpH2Stream, XhttpMode, httpupgrade_connect,
};

use crate::vless::codec::{
    VlessAddons, VlessCommand, VlessRequest, encode_vless_request, write_vless_request,
};
use crate::vless::vision::VisionStream;
use crate::vless::xray_enc::{XrayVlessEncConfig, XrayVlessEncStream};

#[derive(Debug, Clone)]
pub enum VlessSecurity {
    None,
    Tls {
        server_name: String,
        alpn: Vec<String>,
        insecure: bool,
    },
    Reality {
        server_name: String,
        public_key_b64: String,
        short_id_hex: String,
    },
}

#[derive(Debug, Clone)]
pub enum VlessTransport {
    Raw,
    Ws {
        path: String,
        host: Option<String>,
    },
    TcpHttp {
        path: String,
        host: Option<String>,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
    Grpc {
        service_name: String,
        host: Option<String>,
    },
    Xhttp {
        path: String,
        host: Option<String>,
        mode: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct VlessOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub flow: Option<String>,
    pub encryption: Option<String>,
    pub security: VlessSecurity,
    pub transport: VlessTransport,
    pub connect_timeout: Duration,
}

pub struct VlessOutbound {
    config: VlessOutboundConfig,
    utls_client: Option<UtlsClient>,
    reality_client: Option<RealityClient>,
    xray_enc: Option<XrayVlessEncConfig>,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for VlessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl VlessOutbound {
    pub fn new(config: VlessOutboundConfig) -> Result<Self> {
        let mut utls_client = None;
        let mut reality_client = None;

        match &config.security {
            VlessSecurity::None => {}
            VlessSecurity::Tls { alpn, insecure, .. } => {
                let opts = match &config.transport {
                    VlessTransport::Ws { .. }
                    | VlessTransport::TcpHttp { .. }
                    | VlessTransport::HttpUpgrade { .. } => UtlsClientOptions {
                        alpn: vec![b"http/1.1".to_vec()],
                    },
                    VlessTransport::Grpc { .. } | VlessTransport::Xhttp { .. } => {
                        let tcp_alpn: Vec<Vec<u8>> = alpn
                            .iter()
                            .filter(|a| !a.eq_ignore_ascii_case("h3"))
                            .map(|a| a.as_bytes().to_vec())
                            .collect();
                        if tcp_alpn.is_empty() {
                            UtlsClientOptions {
                                alpn: vec![b"h2".to_vec()],
                            }
                        } else {
                            UtlsClientOptions { alpn: tcp_alpn }
                        }
                    }
                    VlessTransport::Raw => {
                        let tcp_alpn: Vec<Vec<u8>> = alpn
                            .iter()
                            .filter(|a| !a.eq_ignore_ascii_case("h3"))
                            .map(|a| a.as_bytes().to_vec())
                            .collect();
                        if tcp_alpn.is_empty() {
                            UtlsClientOptions::default()
                        } else {
                            UtlsClientOptions { alpn: tcp_alpn }
                        }
                    }
                };
                utls_client = Some(UtlsClient::new(opts).with_insecure(*insecure));
            }
            VlessSecurity::Reality {
                server_name,
                public_key_b64,
                short_id_hex,
            } => {
                let decoded = URL_SAFE_NO_PAD
                    .decode(public_key_b64.trim())
                    .or_else(|_| URL_SAFE.decode(public_key_b64.trim()))
                    .or_else(|_| STANDARD.decode(public_key_b64.trim()))
                    .map_err(|e| {
                        ZurvanError::Protocol(format!("invalid REALITY public_key base64: {e}"))
                    })?;
                let server_public_key: [u8; 32] = decoded.try_into().map_err(|_| {
                    ZurvanError::Protocol("REALITY public_key must decode to 32 bytes".to_owned())
                })?;
                let short_id = if short_id_hex.is_empty() {
                    [0_u8; 8]
                } else {
                    parse_short_id_hex(short_id_hex)?
                };
                reality_client = Some(RealityClient::new(RealityClientConfig {
                    server_name: server_name.clone(),
                    public_key: server_public_key,
                    short_id,
                    fingerprint: BrowserProfile::ChromeLatest,
                    handshake_timeout: Duration::from_secs(10),
                }));
            }
        }

        let xray_enc = match &config.encryption {
            Some(enc) if !enc.is_empty() && enc != "none" => Some(XrayVlessEncConfig::parse(enc)?),
            _ => None,
        };

        Ok(Self {
            config,
            utls_client,
            reality_client,
            xray_enc,
            dialer: None,
        })
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: std::sync::Arc<dyn zurvan_common::Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    async fn dial_transport_inner(
        &self,
    ) -> Result<(
        BoxedStream,
        Option<TlsDirectBypass>,
        Duration,
        Duration,
        Duration,
    )> {
        let timing_on = tracing::enabled!(tracing::Level::DEBUG);
        let t0 = timing_on.then(std::time::Instant::now);
        let tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let t_tcp = t0.map_or(Duration::ZERO, |t| t.elapsed());
        let base_io: BoxedStream = if let Some(frag_cfg) = zurvan_transport::default_tcp_fragment()
        {
            Box::new(zurvan_transport::FragmentedStream::new(tcp, frag_cfg))
        } else {
            tcp
        };

        let (secured, tls_bypass): (BoxedStream, Option<TlsDirectBypass>) =
            match &self.config.security {
                VlessSecurity::None => (base_io, None),
                VlessSecurity::Tls { server_name, .. } => {
                    let client = self
                        .utls_client
                        .as_ref()
                        .ok_or_else(|| ZurvanError::Other("missing uTLS client".to_owned()))?;
                    let sni = if server_name.is_empty() {
                        self.config.server.as_str()
                    } else {
                        server_name.as_str()
                    };
                    let utls_stream = client.connect(base_io, sni).await?;
                    let bypass = utls_stream.direct_bypass();
                    (Box::new(utls_stream), Some(bypass))
                }
                VlessSecurity::Reality { .. } => {
                    let client = self
                        .reality_client
                        .as_ref()
                        .ok_or_else(|| ZurvanError::Other("missing REALITY client".to_owned()))?;
                    let (stream, bypass) = client.connect_with_bypass(base_io).await?;
                    (stream, Some(bypass))
                }
            };
        let t_tls = t0.map_or(Duration::ZERO, |t| t.elapsed());

        let transport_stream: BoxedStream = match &self.config.transport {
            VlessTransport::Raw => secured,
            VlessTransport::Ws { path, host } => {
                let ws_cfg = WsConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                    use_tls: !matches!(self.config.security, VlessSecurity::None),
                    ..WsConfig::default()
                };
                Box::new(WsStream::connect(secured, &ws_cfg, &[]).await?)
            }
            VlessTransport::TcpHttp { path, host } => {
                let cfg = TcpHttpHeaderConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                };
                Box::new(TcpHttpHeaderStream::new(secured, &cfg))
            }
            VlessTransport::HttpUpgrade { path, host } => {
                let hu_cfg = HttpUpgradeConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                    ..HttpUpgradeConfig::default()
                };
                Box::new(httpupgrade_connect(secured, &hu_cfg).await?)
            }
            VlessTransport::Grpc { service_name, host } => {
                let h = host.as_deref().unwrap_or(&self.config.server);
                Box::new(GrpcH2Stream::connect(secured, h, service_name).await?)
            }
            VlessTransport::Xhttp { path, host, mode } => {
                let h = host.as_deref().unwrap_or(&self.config.server);
                let pad = AdaptivePaddingProfile::default();
                let xmode = XhttpMode::parse(mode.as_deref());
                XhttpH2Stream::connect_mode(secured, h, path, xmode, &pad, None).await?
            }
        };

        let transport_stream: BoxedStream = if let Some(enc_cfg) = &self.xray_enc {
            Box::new(XrayVlessEncStream::connect(transport_stream, enc_cfg).await?)
        } else {
            transport_stream
        };
        let t_enc = t0.map_or(Duration::ZERO, |t| t.elapsed());
        Ok((transport_stream, tls_bypass, t_tcp, t_tls, t_enc))
    }

    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let (mut transport_stream, tls_bypass, t_tcp, t_tls, t_enc) =
            self.dial_transport_inner().await?;

        let flow = self.config.flow.clone().unwrap_or_default();
        let req = VlessRequest {
            uuid: self.config.uuid,
            addons: VlessAddons {
                flow: flow.clone(),
                seed: Vec::new(),
            },
            command: VlessCommand::Tcp,
            destination: Some(meta.destination.clone()),
        };
        tracing::debug!(
            tcp_ms = t_tcp.as_millis(),
            tls_ms = t_tls.saturating_sub(t_tcp).as_millis(),
            enc_ms = t_enc.saturating_sub(t_tls).as_millis(),
            total_dial_ms = t_enc.as_millis(),
            "VLESS dial_tcp timings"
        );

        if matches!(
            flow.as_str(),
            "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
        ) {
            write_vless_request(&mut transport_stream, &req).await?;
            let vless_stream = VlessClientStream::new(transport_stream);
            let mut vision = VisionStream::new(vless_stream, self.config.uuid);
            if let Some(bypass) = tls_bypass {
                vision = vision.with_tls_bypass(bypass);
            }
            Ok(Box::new(vision))
        } else {
            let req_bytes = encode_vless_request(&req)?;
            Ok(Box::new(VlessClientStream::with_pending_header(
                transport_stream,
                req_bytes,
            )))
        }
    }

    async fn dial_udp_inner(&self, meta: &SessionMeta) -> Result<BoxedPacketConn> {
        let (mut transport_stream, _, _, _, _) = self.dial_transport_inner().await?;
        let req = VlessRequest {
            uuid: self.config.uuid,
            addons: VlessAddons::default(),
            command: VlessCommand::Udp,
            destination: Some(meta.destination.clone()),
        };
        write_vless_request(&mut transport_stream, &req).await?;
        transport_stream.flush().await?;
        let vless_stream: BoxedStream = Box::new(VlessClientStream::new(transport_stream));
        Ok(Box::new(VlessUdpPacketConn::new(
            vless_stream,
            meta.destination.clone(),
        )))
    }
}

impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move { self.dial_udp_inner(meta).await })
    }
}

struct VlessUdpPacketConn {
    reader: Mutex<ReadHalf<BoxedStream>>,
    writer: Mutex<WriteHalf<BoxedStream>>,
    destination: Address,
}

impl VlessUdpPacketConn {
    fn new(stream: BoxedStream, destination: Address) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
            destination,
        }
    }
}

impl PacketConn for VlessUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            let mut len_buf = [0_u8; 2];
            r.read_exact(&mut len_buf).await?;
            let pkt_len = usize::from(u16::from_be_bytes(len_buf));
            if pkt_len > buf.len() {
                let mut tmp = vec![0_u8; pkt_len];
                r.read_exact(&mut tmp).await?;
                buf.copy_from_slice(&tmp[..buf.len()]);
                return Ok((buf.len(), self.destination.clone()));
            }
            r.read_exact(&mut buf[..pkt_len]).await?;
            Ok((pkt_len, self.destination.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let len = u16::try_from(buf.len())
                .map_err(|_| ZurvanError::Protocol("VLESS UDP packet exceeds 64 KiB".to_owned()))?;
            let mut frame = Vec::with_capacity(2 + buf.len());
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(buf);
            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut w = self.writer.lock().await;
            let _ = w.shutdown().await;
            Ok(())
        })
    }
}

#[derive(Debug)]
enum RespHeaderState {
    HeaderPrefix { buf: [u8; 2], read: usize },

    SkipAddons { remaining: usize },

    Streaming,
}

#[derive(Debug)]
pub struct VlessClientStream<S> {
    inner: S,
    state: RespHeaderState,
    pending_req: Option<Vec<u8>>,
    pending_pos: usize,
}

impl<S> VlessClientStream<S> {
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            state: RespHeaderState::HeaderPrefix {
                buf: [0; 2],
                read: 0,
            },
            pending_req: None,
            pending_pos: 0,
        }
    }

    pub const fn with_pending_header(inner: S, req_header: Vec<u8>) -> Self {
        Self {
            inner,
            state: RespHeaderState::HeaderPrefix {
                buf: [0; 2],
                read: 0,
            },
            pending_req: Some(req_header),
            pending_pos: 0,
        }
    }

    #[inline]
    const fn is_passthrough(&self) -> bool {
        matches!(self.state, RespHeaderState::Streaming) && self.pending_req.is_none()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.state {
                RespHeaderState::HeaderPrefix { buf: hbuf, read } => {
                    let mut tmp = ReadBuf::new(&mut hbuf[*read..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *read += n;
                            if *read == 2 {
                                if hbuf[0] != 0x00 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("invalid VLESS response version: {:#x}", hbuf[0]),
                                    )));
                                }
                                let addons_len = usize::from(hbuf[1]);
                                this.state = if addons_len == 0 {
                                    RespHeaderState::Streaming
                                } else {
                                    RespHeaderState::SkipAddons {
                                        remaining: addons_len,
                                    }
                                };
                            }
                        }
                    }
                }
                RespHeaderState::SkipAddons { remaining } => {
                    let mut discard = [0_u8; 256];
                    let take = (*remaining).min(discard.len());
                    let mut tmp = ReadBuf::new(&mut discard[..take]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *remaining -= n;
                            if *remaining == 0 {
                                this.state = RespHeaderState::Streaming;
                            }
                        }
                    }
                }
                RespHeaderState::Streaming => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(hdr) = this.pending_req.as_ref() {
            while this.pending_pos < hdr.len() {
                let hdr_rem = &hdr[this.pending_pos..];
                let bufs = [io::IoSlice::new(hdr_rem), io::IoSlice::new(buf)];
                match Pin::new(&mut this.inner).poll_write_vectored(cx, &bufs) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero flushing VLESS request header",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        if n >= hdr_rem.len() {
                            let body_written = n - hdr_rem.len();
                            this.pending_req = None;
                            this.pending_pos = 0;
                            if body_written > 0 || buf.is_empty() {
                                return Poll::Ready(Ok(body_written));
                            }
                            return Pin::new(&mut this.inner).poll_write(cx, buf);
                        }
                        this.pending_pos += n;
                    }
                }
            }
            this.pending_req = None;
            this.pending_pos = 0;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(hdr) = this.pending_req.as_ref() {
            while this.pending_pos < hdr.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &hdr[this.pending_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero flushing VLESS request header",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.pending_pos += n,
                }
            }
            this.pending_req = None;
            this.pending_pos = 0;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VlessClientStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.is_passthrough() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        if self.is_passthrough() {
            self.inner.as_tcp_stream()
        } else {
            None
        }
    }
}
