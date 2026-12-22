use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Inbound, Network, Outbound, Result,
    SessionMeta, ZurvanError,
};

use crate::inbound::SessionHandler;

#[derive(Debug, Clone)]
pub struct Socks5OutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub connect_timeout: Duration,
}

pub struct Socks5Outbound {
    config: Socks5OutboundConfig,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for Socks5Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Outbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish()
    }
}

impl Socks5Outbound {
    pub const fn new(config: Socks5OutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(
        mut self,
        dialer: std::sync::Arc<dyn zurvan_common::Dialer>,
    ) -> Self {
        self.dialer = Some(dialer);
        self
    }

    #[allow(clippy::too_many_lines)]
    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let mut tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let has_auth = self.config.username.is_some();
        if has_auth {
            tcp.write_all(&[0x05, 0x02, 0x00, 0x02])
                .await
                .map_err(ZurvanError::Io)?;
        } else {
            tcp.write_all(&[0x05, 0x01, 0x00])
                .await
                .map_err(ZurvanError::Io)?;
        }

        let mut method_resp = [0_u8; 2];
        tcp.read_exact(&mut method_resp)
            .await
            .map_err(ZurvanError::Io)?;
        if method_resp[0] != 0x05 {
            return Err(ZurvanError::Protocol("invalid SOCKS5 version reply".into()));
        }
        match method_resp[1] {
            0x00 => {}
            0x02 => {
                let user = self.config.username.as_deref().unwrap_or("");
                let pass = self.config.password.as_deref().unwrap_or("");
                let ulen = u8::try_from(user.len()).map_err(|_| {
                    ZurvanError::Protocol("SOCKS5 username exceeds 255 bytes".into())
                })?;
                let plen = u8::try_from(pass.len()).map_err(|_| {
                    ZurvanError::Protocol("SOCKS5 password exceeds 255 bytes".into())
                })?;
                let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
                auth_buf.push(0x01);
                auth_buf.push(ulen);
                auth_buf.extend_from_slice(user.as_bytes());
                auth_buf.push(plen);
                auth_buf.extend_from_slice(pass.as_bytes());
                tcp.write_all(&auth_buf).await.map_err(ZurvanError::Io)?;
                let mut auth_resp = [0_u8; 2];
                tcp.read_exact(&mut auth_resp)
                    .await
                    .map_err(ZurvanError::Io)?;
                if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                    return Err(ZurvanError::Protocol(
                        "SOCKS5 upstream rejected credentials".into(),
                    ));
                }
            }
            m => {
                return Err(ZurvanError::Protocol(format!(
                    "SOCKS5 upstream selected unsupported auth method 0x{m:02x}"
                )));
            }
        }

        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match &meta.destination.host {
            Host::Ip(IpAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            Host::Domain(d) => {
                let db = d.as_bytes();
                if db.len() > 255 {
                    return Err(ZurvanError::Protocol("SOCKS5 domain > 255 bytes".into()));
                }
                req.push(0x03);
                req.push(db.len() as u8);
                req.extend_from_slice(db);
            }
            Host::Ip(IpAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
        req.extend_from_slice(&meta.destination.port.to_be_bytes());
        tcp.write_all(&req).await.map_err(ZurvanError::Io)?;

        let mut hdr = [0_u8; 4];
        tcp.read_exact(&mut hdr).await.map_err(ZurvanError::Io)?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(ZurvanError::Protocol(format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                hdr[1]
            )));
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0_u8; 6];
                tcp.read_exact(&mut skip).await.map_err(ZurvanError::Io)?;
            }
            0x03 => {
                let mut len = [0_u8; 1];
                tcp.read_exact(&mut len).await.map_err(ZurvanError::Io)?;
                let mut skip = vec![0_u8; usize::from(len[0]) + 2];
                tcp.read_exact(&mut skip).await.map_err(ZurvanError::Io)?;
            }
            0x04 => {
                let mut skip = [0_u8; 18];
                tcp.read_exact(&mut skip).await.map_err(ZurvanError::Io)?;
            }
            atyp => {
                return Err(ZurvanError::Protocol(format!(
                    "SOCKS5 reply invalid ATYP 0x{atyp:02x}"
                )));
            }
        }

        Ok(Box::new(tcp))
    }

    #[allow(clippy::too_many_lines)]
    async fn dial_udp_inner(&self) -> Result<BoxedPacketConn> {
        let mut tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let has_auth = self.config.username.is_some();
        if has_auth {
            tcp.write_all(&[0x05, 0x02, 0x00, 0x02])
                .await
                .map_err(ZurvanError::Io)?;
        } else {
            tcp.write_all(&[0x05, 0x01, 0x00])
                .await
                .map_err(ZurvanError::Io)?;
        }

        let mut method_resp = [0_u8; 2];
        tcp.read_exact(&mut method_resp)
            .await
            .map_err(ZurvanError::Io)?;
        if method_resp[0] != 0x05 {
            return Err(ZurvanError::Protocol("invalid SOCKS5 version reply".into()));
        }
        match method_resp[1] {
            0x00 => {}
            0x02 => {
                let user = self.config.username.as_deref().unwrap_or("");
                let pass = self.config.password.as_deref().unwrap_or("");
                let ulen = u8::try_from(user.len()).map_err(|_| {
                    ZurvanError::Protocol("SOCKS5 username exceeds 255 bytes".into())
                })?;
                let plen = u8::try_from(pass.len()).map_err(|_| {
                    ZurvanError::Protocol("SOCKS5 password exceeds 255 bytes".into())
                })?;
                let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
                auth_req.push(0x01);
                auth_req.push(ulen);
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(plen);
                auth_req.extend_from_slice(pass.as_bytes());
                tcp.write_all(&auth_req).await.map_err(ZurvanError::Io)?;
                let mut auth_resp = [0_u8; 2];
                tcp.read_exact(&mut auth_resp)
                    .await
                    .map_err(ZurvanError::Io)?;
                if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                    return Err(ZurvanError::Protocol(
                        "SOCKS5 UDP ASSOCIATE authentication rejected".into(),
                    ));
                }
            }
            m => {
                return Err(ZurvanError::Protocol(format!(
                    "SOCKS5 upstream selected unsupported auth method 0x{m:02x}"
                )));
            }
        }

        let req = [0x05_u8, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        tcp.write_all(&req).await.map_err(ZurvanError::Io)?;
        tcp.flush().await.map_err(ZurvanError::Io)?;

        let mut hdr = [0_u8; 4];
        tcp.read_exact(&mut hdr).await.map_err(ZurvanError::Io)?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(ZurvanError::Protocol(format!(
                "SOCKS5 UDP ASSOCIATE rejected (REP=0x{:02x})",
                hdr[1]
            )));
        }

        let relay_addr = match hdr[3] {
            0x01 => {
                let mut b = [0_u8; 6];
                tcp.read_exact(&mut b).await.map_err(ZurvanError::Io)?;
                let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                let resolved_ip = if ip.is_unspecified() {
                    if let Ok(parsed) = self.config.server.parse::<std::net::IpAddr>() {
                        parsed
                    } else {
                        let addrs = zurvan_net::resolve_host_cached(
                            &self.config.server,
                            port,
                            self.config.connect_timeout,
                        )
                        .await?;
                        addrs[0].ip()
                    }
                } else {
                    std::net::IpAddr::V4(ip)
                };
                SocketAddr::new(resolved_ip, port)
            }
            0x04 => {
                let mut b = [0_u8; 18];
                tcp.read_exact(&mut b).await.map_err(ZurvanError::Io)?;
                let mut oct = [0_u8; 16];
                oct.copy_from_slice(&b[..16]);
                let ip = std::net::Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([b[16], b[17]]);
                let resolved_ip = if ip.is_unspecified() {
                    if let Ok(parsed) = self.config.server.parse::<std::net::IpAddr>() {
                        parsed
                    } else {
                        let addrs = zurvan_net::resolve_host_cached(
                            &self.config.server,
                            port,
                            self.config.connect_timeout,
                        )
                        .await?;
                        addrs[0].ip()
                    }
                } else {
                    std::net::IpAddr::V6(ip)
                };
                SocketAddr::new(resolved_ip, port)
            }
            0x03 => {
                let mut len = [0_u8; 1];
                tcp.read_exact(&mut len).await.map_err(ZurvanError::Io)?;
                let mut d = vec![0_u8; usize::from(len[0]) + 2];
                tcp.read_exact(&mut d).await.map_err(ZurvanError::Io)?;
                let domain = String::from_utf8_lossy(&d[..usize::from(len[0])]);
                let port = u16::from_be_bytes([
                    d[usize::from(len[0])],
                    d[usize::from(len[0]) + 1],
                ]);
                let addrs = zurvan_net::resolve_host_cached(
                    &domain,
                    port,
                    self.config.connect_timeout,
                )
                .await?;
                addrs[0]
            }
            atyp => {
                return Err(ZurvanError::Protocol(format!(
                    "SOCKS5 UDP ASSOCIATE invalid ATYP 0x{atyp:02x}"
                )));
            }
        };

        let bind_addr = if relay_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let udp = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(ZurvanError::Io)?;
        Ok(Box::new(Socks5UdpPacketConn {
            control: tokio::sync::Mutex::new(tcp),
            udp,
            relay_addr,
        }))
    }
}

pub struct Socks5UdpPacketConn {
    control: tokio::sync::Mutex<BoxedStream>,
    udp: tokio::net::UdpSocket,
    relay_addr: SocketAddr,
}

impl std::fmt::Debug for Socks5UdpPacketConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5UdpPacketConn")
            .field("relay_addr", &self.relay_addr)
            .finish_non_exhaustive()
    }
}

impl zurvan_common::PacketConn for Socks5UdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut raw = vec![0_u8; 65_535];
            let (n, _) = self.udp.recv_from(&mut raw).await.map_err(ZurvanError::Io)?;
            let (addr, payload) = crate::inbound::socks5::decode_socks5_udp_packet(&raw[..n])?;
            let take = payload.len().min(buf.len());
            buf[..take].copy_from_slice(&payload[..take]);
            Ok((take, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let pkt = crate::inbound::socks5::encode_socks5_udp_packet(target, buf)?;
            self.udp
                .send_to(&pkt, self.relay_addr)
                .await
                .map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.udp.local_addr().map_err(ZurvanError::Io)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut ctrl = self.control.lock().await;
            let _ = ctrl.shutdown().await;
            Ok(())
        })
    }
}

impl Outbound for Socks5Outbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(self.dial_tcp_inner(meta))
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(self.dial_udp_inner())
    }
}

#[derive(Debug, Clone)]
pub struct HttpOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: bool,
    pub connect_timeout: Duration,
}

pub struct HttpOutbound {
    config: HttpOutboundConfig,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for HttpOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish()
    }
}

impl HttpOutbound {
    pub const fn new(config: HttpOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(
        mut self,
        dialer: std::sync::Arc<dyn zurvan_common::Dialer>,
    ) -> Self {
        self.dialer = Some(dialer);
        self
    }

    #[allow(clippy::too_many_lines)]
    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let mut stream: BoxedStream = if self.config.tls {
            let tls_client = zurvan_tls::TlsClient::new(zurvan_tls::TlsClientOptions {
                alpn: vec![b"http/1.1".to_vec()],
                ..zurvan_tls::TlsClientOptions::default()
            })?;
            Box::new(tls_client.connect(tcp, &self.config.server).await?)
        } else {
            tcp
        };

        let target = meta.destination.to_string();
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(user) = &self.config.username {
            let pass = self.config.password.as_deref().unwrap_or("");
            let creds = STANDARD.encode(format!("{user}:{pass}"));
            req.push_str("Proxy-Authorization: Basic ");
            req.push_str(&creds);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(ZurvanError::Io)?;
        stream.flush().await.map_err(ZurvanError::Io)?;

        let mut resp = Vec::with_capacity(256);
        let mut byte = [0_u8; 1];
        let mut got_end = false;
        while resp.len() < 4096 {
            let n = stream.read(&mut byte).await.map_err(ZurvanError::Io)?;
            if n == 0 {
                return Err(ZurvanError::Closed("HTTP CONNECT proxy closed connection"));
            }
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                got_end = true;
                break;
            }
        }
        if !got_end {
            return Err(ZurvanError::Protocol(
                "HTTP CONNECT response headers exceeded 4096 bytes".into(),
            ));
        }
        let head = String::from_utf8_lossy(&resp);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(ZurvanError::Protocol(format!(
                "HTTP CONNECT proxy returned status {status}"
            )));
        }

        Ok(stream)
    }
}

impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(self.dial_tcp_inner(meta))
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Protocol(
                "HTTP CONNECT outbound does not support UDP".into(),
            ))
        })
    }
}

pub struct TunnelInbound {
    tag: String,
    bind_addr: SocketAddr,
    target: Address,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TunnelInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl TunnelInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        target: Address,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            target,
            handler,
        }
    }
}

impl Inbound for TunnelInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                target = %self.target,
                "tunnel (dokodemo-door) inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "tunnel accept failed");
                                continue;
                            }
                        };
                        let _ = stream.set_nodelay(true);
                        let meta = SessionMeta::new(
                            Network::Tcp,
                            peer,
                            self.target.clone(),
                            self.tag.as_str(),
                        );
                        let h = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = h.handle_tcp(meta, Box::new(stream), conn_cancel).await {
                                debug!(error = %err, "tunnel session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
