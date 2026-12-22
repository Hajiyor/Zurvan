use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxedStream, Host, RelayConfig, Result, TrafficCounters, ZurvanError,
    copy_bidirectional_pooled,
};
use zurvan_crypto::constant_time_eq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrojanCommand {
    Connect = 0x01,
    UdpAssociate = 0x03,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    pub user: String,
    pub command: TrojanCommand,
    pub destination: Address,
}

pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    use std::fmt::Write as _;
    let digest = Sha224::digest(password.as_bytes());
    let mut hex = String::with_capacity(56);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    let mut out = [0_u8; 56];
    out.copy_from_slice(hex.as_bytes());
    out
}

pub async fn write_trojan_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    command: TrojanCommand,
    dest: &Address,
) -> Result<()> {
    let hash = trojan_password_hash(password);
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(b"\r\n");
    buf.push(command as u8);

    match &dest.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| {
                ZurvanError::InvalidAddress("Trojan domain exceeds 255 bytes".to_owned())
            })?;
            buf.push(0x03);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&dest.port.to_be_bytes());
    buf.extend_from_slice(b"\r\n");
    writer.write_all(&buf).await?;
    Ok(())
}

pub enum TrojanAcceptOutcome {
    Authorized(TrojanRequest, BoxedStream),
    FallbackCompleted { bytes_up: u64, bytes_down: u64 },
}

impl std::fmt::Debug for TrojanAcceptOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authorized(req, _) => f.debug_tuple("Authorized").field(req).finish(),
            Self::FallbackCompleted {
                bytes_up,
                bytes_down,
            } => f
                .debug_struct("FallbackCompleted")
                .field("bytes_up", bytes_up)
                .field("bytes_down", bytes_down)
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrojanServer {
    users: std::sync::Arc<dashmap::DashMap<[u8; 56], String>>,
    fallback_addr: Option<SocketAddr>,
}

impl TrojanServer {
    pub fn new(fallback_addr: Option<SocketAddr>) -> Self {
        Self {
            users: std::sync::Arc::new(dashmap::DashMap::new()),
            fallback_addr,
        }
    }

    pub fn add_user(&mut self, name: impl Into<String>, password: &str) {
        self.add_user_live(name, password);
    }

    pub fn add_user_live(&self, name: impl Into<String>, password: &str) {
        let hash = trojan_password_hash(password);
        self.users.insert(hash, name.into());
    }

    pub fn remove_user_by_name(&self, name: &str) -> bool {
        let before = self.users.len();
        self.users.retain(|_, v| v != name);
        self.users.len() < before
    }

    pub async fn handle_connection(
        &self,
        mut stream: BoxedStream,
        cancel: CancellationToken,
    ) -> Result<TrojanAcceptOutcome> {
        let mut peek = [0_u8; 58];
        let mut filled = 0_usize;
        while filled < peek.len() {
            let n = stream.read(&mut peek[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;

            if filled >= 4 && !peek[..filled.min(56)].iter().all(u8::is_ascii_hexdigit) {
                break;
            }
        }

        if filled == 58
            && &peek[56..58] == b"\r\n"
            && let Some(user) = self.find_user_ct(&peek[..56])
        {
            let cmd_byte = stream.read_u8().await?;
            let command = match cmd_byte {
                0x01 => TrojanCommand::Connect,
                0x03 => TrojanCommand::UdpAssociate,
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported Trojan command: {other:#x}"
                    )));
                }
            };
            let atyp = stream.read_u8().await?;
            let host = match atyp {
                0x01 => {
                    let mut oct = [0_u8; 4];
                    stream.read_exact(&mut oct).await?;
                    Host::Ip(IpAddr::V4(Ipv4Addr::from(oct)))
                }
                0x03 => {
                    let len = usize::from(stream.read_u8().await?);
                    let mut d = vec![0_u8; len];
                    stream.read_exact(&mut d).await?;
                    let s = String::from_utf8(d).map_err(|_| {
                        ZurvanError::InvalidAddress("non-UTF8 Trojan domain".to_owned())
                    })?;
                    Host::Domain(s)
                }
                0x04 => {
                    let mut oct = [0_u8; 16];
                    stream.read_exact(&mut oct).await?;
                    Host::Ip(IpAddr::V6(Ipv6Addr::from(oct)))
                }
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported Trojan ATYP: {other:#x}"
                    )));
                }
            };
            let port = stream.read_u16().await?;
            let mut crlf = [0_u8; 2];
            stream.read_exact(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(ZurvanError::Protocol(
                    "missing Trojan CRLF trailer".to_owned(),
                ));
            }
            return Ok(TrojanAcceptOutcome::Authorized(
                TrojanRequest {
                    user,
                    command,
                    destination: Address { host, port },
                },
                stream,
            ));
        }

        let Some(fallback) = self.fallback_addr else {
            return Err(ZurvanError::Protocol(
                "Trojan auth failed (no fallback)".to_owned(),
            ));
        };
        let mut dest = TcpStream::connect(fallback).await?;
        dest.write_all(&peek[..filled]).await?;
        let counters = TrafficCounters::new();
        let stats = copy_bidirectional_pooled(
            &mut stream,
            &mut dest,
            &counters,
            &cancel,
            RelayConfig::default(),
        )
        .await?;
        Ok(TrojanAcceptOutcome::FallbackCompleted {
            bytes_up: stats.a_to_b + filled as u64,
            bytes_down: stats.b_to_a,
        })
    }

    fn find_user_ct(&self, candidate: &[u8]) -> Option<String> {
        let mut matched: Option<String> = None;
        for entry in self.users.iter() {
            if constant_time_eq(entry.key(), candidate) {
                matched = Some(entry.value().clone());
            }
        }
        matched
    }
}

#[derive(Debug, Clone)]
pub struct TrojanOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub security: crate::vless::VlessSecurity,
    pub transport: crate::vless::VlessTransport,
    pub connect_timeout: std::time::Duration,
}

pub struct TrojanOutbound {
    config: TrojanOutboundConfig,
    tls_client: Option<zurvan_tls::TlsClient>,
    reality_client: Option<zurvan_tls::RealityClient>,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for TrojanOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl TrojanOutbound {
    pub fn new(config: TrojanOutboundConfig) -> Result<Self> {
        use crate::vless::VlessSecurity;
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

        let mut tls_client = None;
        let mut reality_client = None;

        match &config.security {
            VlessSecurity::None => {}
            VlessSecurity::Tls { alpn, insecure, .. } => {
                let tcp_alpn: Vec<Vec<u8>> = match &config.transport {
                    crate::vless::VlessTransport::Ws { .. }
                    | crate::vless::VlessTransport::HttpUpgrade { .. } => {
                        vec![b"http/1.1".to_vec()]
                    }
                    _ => alpn
                        .iter()
                        .filter(|a| !a.eq_ignore_ascii_case("h3"))
                        .map(|a| a.as_bytes().to_vec())
                        .collect(),
                };
                tls_client = Some(zurvan_tls::TlsClient::new(zurvan_tls::TlsClientOptions {
                    alpn: tcp_alpn,
                    insecure: *insecure,
                    ..zurvan_tls::TlsClientOptions::default()
                })?);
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
                let public_key: [u8; 32] = decoded.try_into().map_err(|_| {
                    ZurvanError::Protocol("REALITY public_key must decode to 32 bytes".to_owned())
                })?;
                let short_id = if short_id_hex.is_empty() {
                    [0_u8; 8]
                } else {
                    zurvan_tls::parse_short_id_hex(short_id_hex)?
                };
                reality_client = Some(zurvan_tls::RealityClient::new(
                    zurvan_tls::RealityClientConfig {
                        server_name: server_name.clone(),
                        public_key,
                        short_id,
                        fingerprint: zurvan_tls::BrowserProfile::ChromeLatest,
                        handshake_timeout: std::time::Duration::from_secs(10),
                    },
                ));
            }
        }

        Ok(Self {
            config,
            tls_client,
            reality_client,
            dialer: None,
        })
    }

    #[must_use]
    pub fn with_dialer(
        mut self,
        dialer: std::sync::Arc<dyn zurvan_common::Dialer>,
    ) -> Self {
        self.dialer = Some(dialer);
        self
    }

    async fn dial_tcp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        use crate::vless::{VlessSecurity, VlessTransport};
        use zurvan_transport::{
            AdaptivePaddingProfile, FragmentedStream, GrpcH2Stream, HttpUpgradeConfig,
            TcpHttpHeaderConfig, TcpHttpHeaderStream, WsConfig, WsStream, XhttpH2Stream, XhttpMode,
            default_tcp_fragment, httpupgrade_connect,
        };

        let tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let base_io: zurvan_common::BoxedStream = if let Some(frag_cfg) = default_tcp_fragment() {
            Box::new(FragmentedStream::new(tcp, frag_cfg))
        } else {
            tcp
        };

        let secured: zurvan_common::BoxedStream = match &self.config.security {
            VlessSecurity::None => base_io,
            VlessSecurity::Tls { server_name, .. } => {
                let client = self
                    .tls_client
                    .as_ref()
                    .ok_or_else(|| ZurvanError::Other("missing TLS client".to_owned()))?;
                let sni = if server_name.is_empty() {
                    self.config.server.as_str()
                } else {
                    server_name.as_str()
                };
                Box::new(client.connect(base_io, sni).await?)
            }
            VlessSecurity::Reality { .. } => {
                let client = self
                    .reality_client
                    .as_ref()
                    .ok_or_else(|| ZurvanError::Other("missing REALITY client".to_owned()))?;
                client.connect(base_io).await?
            }
        };

        let mut transport_stream: zurvan_common::BoxedStream = match &self.config.transport {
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

        write_trojan_request(
            &mut transport_stream,
            &self.config.password,
            TrojanCommand::Connect,
            &meta.destination,
        )
        .await?;
        Ok(transport_stream)
    }

    async fn dial_udp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedPacketConn> {
        use crate::vless::{VlessSecurity, VlessTransport};
        use zurvan_transport::{
            AdaptivePaddingProfile, GrpcH2Stream, HttpUpgradeConfig, TcpHttpHeaderConfig,
            TcpHttpHeaderStream, WsConfig, WsStream, XhttpH2Stream, XhttpMode, httpupgrade_connect,
        };

        let base_io = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let secured: zurvan_common::BoxedStream = match &self.config.security {
            VlessSecurity::None => base_io,
            VlessSecurity::Tls { server_name, .. } => {
                let client = self
                    .tls_client
                    .as_ref()
                    .ok_or_else(|| ZurvanError::Other("missing Trojan TLS client".to_owned()))?;
                let sni = if server_name.is_empty() {
                    self.config.server.as_str()
                } else {
                    server_name.as_str()
                };
                Box::new(client.connect(base_io, sni).await?)
            }
            VlessSecurity::Reality { .. } => {
                let client = self.reality_client.as_ref().ok_or_else(|| {
                    ZurvanError::Other("missing Trojan REALITY client".to_owned())
                })?;
                client.connect(base_io).await?
            }
        };

        let mut transport_stream: zurvan_common::BoxedStream = match &self.config.transport {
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

        write_trojan_request(
            &mut transport_stream,
            &self.config.password,
            TrojanCommand::UdpAssociate,
            &meta.destination,
        )
        .await?;
        transport_stream.flush().await?;
        let (r, w) = tokio::io::split(transport_stream);
        Ok(Box::new(TrojanUdpPacketConn {
            reader: tokio::sync::Mutex::new(r),
            writer: tokio::sync::Mutex::new(w),
        }))
    }
}

struct TrojanUdpPacketConn {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<zurvan_common::BoxedStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<zurvan_common::BoxedStream>>,
}

impl zurvan_common::PacketConn for TrojanUdpPacketConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> zurvan_common::BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            let mut atyp = [0_u8; 1];
            r.read_exact(&mut atyp).await?;
            let host = match atyp[0] {
                0x01 => {
                    let mut ip = [0_u8; 4];
                    r.read_exact(&mut ip).await?;
                    Host::Ip(IpAddr::V4(Ipv4Addr::from(ip)))
                }
                0x03 => {
                    let mut dlen = [0_u8; 1];
                    r.read_exact(&mut dlen).await?;
                    let mut dom = vec![0_u8; usize::from(dlen[0])];
                    r.read_exact(&mut dom).await?;
                    let s = String::from_utf8(dom).map_err(|_| {
                        ZurvanError::InvalidAddress("non-UTF8 Trojan UDP domain".to_owned())
                    })?;
                    Host::Domain(s)
                }
                0x04 => {
                    let mut ip = [0_u8; 16];
                    r.read_exact(&mut ip).await?;
                    Host::Ip(IpAddr::V6(Ipv6Addr::from(ip)))
                }
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "invalid Trojan UDP atyp: {other:#x}"
                    )));
                }
            };
            let mut meta_tail = [0_u8; 6];
            r.read_exact(&mut meta_tail).await?;
            if &meta_tail[4..6] != b"\r\n" {
                return Err(ZurvanError::Protocol(
                    "missing Trojan UDP CRLF trailer".to_owned(),
                ));
            }
            let port = u16::from_be_bytes([meta_tail[0], meta_tail[1]]);
            let plen = usize::from(u16::from_be_bytes([meta_tail[2], meta_tail[3]]));
            let addr = Address { host, port };
            if plen > buf.len() {
                let mut tmp = vec![0_u8; plen];
                r.read_exact(&mut tmp).await?;
                buf.copy_from_slice(&tmp[..buf.len()]);
                return Ok((buf.len(), addr));
            }
            r.read_exact(&mut buf[..plen]).await?;
            Ok((plen, addr))
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a Address,
    ) -> zurvan_common::BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let plen = u16::try_from(buf.len()).map_err(|_| {
                ZurvanError::Protocol("Trojan UDP payload exceeds 64 KiB".to_owned())
            })?;
            let mut frame = Vec::with_capacity(64 + buf.len());
            match &target.host {
                Host::Ip(IpAddr::V4(v4)) => {
                    frame.push(0x01);
                    frame.extend_from_slice(&v4.octets());
                }
                Host::Domain(d) => {
                    let dlen = u8::try_from(d.len()).map_err(|_| {
                        ZurvanError::InvalidAddress("Trojan UDP domain too long".to_owned())
                    })?;
                    frame.push(0x03);
                    frame.push(dlen);
                    frame.extend_from_slice(d.as_bytes());
                }
                Host::Ip(IpAddr::V6(v6)) => {
                    frame.push(0x04);
                    frame.extend_from_slice(&v6.octets());
                }
            }
            frame.extend_from_slice(&target.port.to_be_bytes());
            frame.extend_from_slice(&plen.to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(buf);

            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(std::net::SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        ))
    }

    fn close(&self) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut w = self.writer.lock().await;
            let _ = w.shutdown().await;
            Ok(())
        })
    }
}

impl zurvan_common::Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move { self.dial_udp_inner(meta).await })
    }
}

pub struct TrojanInbound {
    tag: String,
    listen: SocketAddr,
    server: std::sync::Arc<TrojanServer>,
    tls: Option<std::sync::Arc<zurvan_tls::TlsServer>>,
    handler: std::sync::Arc<dyn crate::inbound::SessionHandler>,
}

impl std::fmt::Debug for TrojanInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanInbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl TrojanInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        server: TrojanServer,
        tls: Option<std::sync::Arc<zurvan_tls::TlsServer>>,
        handler: std::sync::Arc<dyn crate::inbound::SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            server: std::sync::Arc::new(server),
            tls,
            handler,
        }
    }

    pub fn server_handle(&self) -> std::sync::Arc<TrojanServer> {
        std::sync::Arc::clone(&self.server)
    }
}

impl zurvan_common::Inbound for TrojanInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                zurvan_net::TcpListenerFactory::new(zurvan_net::TcpListenerOptions::default())
                    .bind_tokio(self.listen)?;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (tcp, peer) = res?;
                        let _ = tcp.set_nodelay(true);
                        let tag = self.tag.clone();
                        let server = std::sync::Arc::clone(&self.server);
                        let tls = self.tls.clone();
                        let handler = std::sync::Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();

                        tokio::spawn(async move {
                            let stream: zurvan_common::BoxedStream = if let Some(t) = tls {
                                match t.accept(tcp).await {
                                    Ok(s) => Box::new(s),
                                    Err(_) => return,
                                }
                            } else {
                                Box::new(tcp)
                            };
                            match server.handle_connection(stream, conn_cancel.clone()).await {
                                Ok(TrojanAcceptOutcome::Authorized(req, s)) => {
                                    match req.command {
                                        TrojanCommand::Connect => {
                                            let meta = zurvan_common::SessionMeta::new(
                                                zurvan_common::Network::Tcp,
                                                peer,
                                                req.destination,
                                                tag.clone(),
                                            )
                                            .with_user(req.user);
                                            if let Err(err) = handler.handle_tcp(meta, s, conn_cancel).await {
                                                tracing::debug!(tag = %tag, %peer, error = %err, "Trojan TCP session ended");
                                            }
                                        }
                                        TrojanCommand::UdpAssociate => {
                                            let (r, w) = tokio::io::split(s);
                                            let pkt_conn = Box::new(TrojanUdpPacketConn {
                                                reader: tokio::sync::Mutex::new(r),
                                                writer: tokio::sync::Mutex::new(w),
                                            });
                                            let meta = zurvan_common::SessionMeta::new(
                                                zurvan_common::Network::Udp,
                                                peer,
                                                req.destination,
                                                tag.clone(),
                                            )
                                            .with_user(req.user);
                                            if let Err(err) = handler.handle_udp(meta, pkt_conn, conn_cancel).await {
                                                tracing::debug!(tag = %tag, %peer, error = %err, "Trojan UDP session ended");
                                            }
                                        }
                                    }
                                }
                                Ok(TrojanAcceptOutcome::FallbackCompleted { .. }) => {}
                                Err(err) => {
                                    tracing::debug!(tag = %tag, %peer, error = %err, "Trojan handshake failed");
                                }
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
