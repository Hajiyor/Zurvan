use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Inbound, Network, PacketConn, Result,
    SessionMeta, ZurvanError,
};
use zurvan_net::{TcpListenerFactory, TcpListenerOptions};

use crate::inbound::{AuthStore, SessionHandler};

const SOCKS5_VER: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

pub struct Socks5Inbound {
    tag: String,
    listen: SocketAddr,
    auth: Arc<AuthStore>,
    handler: Arc<dyn SessionHandler>,
    listener_options: TcpListenerOptions,
}

impl std::fmt::Debug for Socks5Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Inbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("auth_enabled", &!self.auth.is_empty())
            .finish_non_exhaustive()
    }
}

impl Socks5Inbound {
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        auth: AuthStore,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            auth: Arc::new(auth),
            handler,
            listener_options: TcpListenerOptions::default(),
        }
    }

    #[must_use]
    pub fn with_listener_options(mut self, options: TcpListenerOptions) -> Self {
        self.listener_options = options;
        self
    }

    pub fn auth_handle(&self) -> Arc<AuthStore> {
        Arc::clone(&self.auth)
    }
}

impl Inbound for Socks5Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                TcpListenerFactory::new(self.listener_options.clone()).bind_tokio(self.listen)?;
            let local_ip = listener.local_addr()?.ip();

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accept = listener.accept() => {
                        let (stream, peer) = accept?;
                        let _ = stream.set_nodelay(true);
                        let tag = self.tag.clone();
                        let auth = Arc::clone(&self.auth);
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = serve_socks5_stream(
                                Box::new(stream),
                                peer,
                                local_ip,
                                &tag,
                                &auth,
                                &handler,
                                conn_cancel,
                            )
                            .await
                            {
                                tracing::debug!("[{tag}] from {peer} closed: {err}");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

pub async fn serve_socks5_stream(
    mut stream: BoxedStream,
    peer_addr: SocketAddr,
    local_ip: IpAddr,
    inbound_tag: &str,
    auth: &AuthStore,
    handler: &Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut header = [0_u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VER {
        return Err(ZurvanError::Protocol(format!(
            "invalid SOCKS5 version: {:#x}",
            header[0]
        )));
    }
    let nmethods = usize::from(header[1]);
    let mut methods = [0_u8; 255];
    stream.read_exact(&mut methods[..nmethods]).await?;
    let offered = &methods[..nmethods];

    let authed_user = if auth.is_empty() {
        if offered.contains(&METHOD_NO_AUTH) {
            stream.write_all(&[SOCKS5_VER, METHOD_NO_AUTH]).await?;
            None
        } else {
            stream
                .write_all(&[SOCKS5_VER, METHOD_NO_ACCEPTABLE])
                .await?;
            return Err(ZurvanError::Protocol(
                "no acceptable SOCKS5 auth method".to_owned(),
            ));
        }
    } else if offered.contains(&METHOD_USER_PASS) {
        stream.write_all(&[SOCKS5_VER, METHOD_USER_PASS]).await?;
        Some(negotiate_user_pass(&mut stream, auth).await?)
    } else {
        stream
            .write_all(&[SOCKS5_VER, METHOD_NO_ACCEPTABLE])
            .await?;
        return Err(ZurvanError::Protocol(
            "SOCKS5 client did not offer username/password auth".to_owned(),
        ));
    };

    let mut req_head = [0_u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS5_VER {
        return Err(ZurvanError::Protocol(
            "invalid SOCKS5 request version".to_owned(),
        ));
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let dest = match read_socks5_address(&mut stream, atyp).await {
        Ok(addr) => addr,
        Err(err) => {
            let _ = write_socks5_reply(
                &mut stream,
                REP_ATYP_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(err);
        }
    };

    match cmd {
        CMD_CONNECT => {
            write_socks5_reply(
                &mut stream,
                REP_SUCCEEDED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await?;

            let mut meta = SessionMeta::new(Network::Tcp, peer_addr, dest, inbound_tag);
            if let Some(user) = authed_user {
                meta = meta.with_user(user);
            }
            handler.handle_tcp(meta, stream, cancel).await
        }
        CMD_UDP_ASSOCIATE => {
            handle_udp_associate(
                stream,
                peer_addr,
                local_ip,
                dest,
                inbound_tag,
                authed_user,
                handler,
                cancel,
            )
            .await
        }
        _ => {
            let _ = write_socks5_reply(
                &mut stream,
                REP_CMD_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            Err(ZurvanError::Protocol(format!(
                "unsupported SOCKS5 command: {cmd:#x}"
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_associate(
    mut stream: BoxedStream,
    peer_addr: SocketAddr,
    local_ip: IpAddr,
    dest: Address,
    inbound_tag: &str,
    authed_user: Option<String>,
    handler: &Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let udp_bind = SocketAddr::new(local_ip, 0);
    let udp_socket = Arc::new(UdpSocket::bind(udp_bind).await?);
    let bound_addr = udp_socket.local_addr()?;

    write_socks5_reply(&mut stream, REP_SUCCEEDED, bound_addr).await?;

    let udp_cancel = cancel.child_token();
    let client_pkt: BoxedPacketConn = Box::new(Socks5UdpConn {
        socket: udp_socket,
        expected_client_ip: peer_addr.ip(),
        client_udp_addr: Mutex::new(None),
    });

    let mut meta = SessionMeta::new(Network::Udp, peer_addr, dest, inbound_tag);
    if let Some(user) = authed_user {
        meta = meta.with_user(user);
    }

    let mut tcp_watch = [0_u8; 16];
    let udp_fut = handler.handle_udp(meta, client_pkt, udp_cancel.clone());
    tokio::pin!(udp_fut);

    tokio::select! {
        res = &mut udp_fut => res,
        () = async {
            while let Ok(n) = stream.read(&mut tcp_watch).await {
                if n == 0 {
                    break;
                }
            }
        } => {
            udp_cancel.cancel();
            Ok(())
        }
    }
}

async fn negotiate_user_pass(stream: &mut BoxedStream, auth: &AuthStore) -> Result<String> {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x01 {
        return Err(ZurvanError::Protocol(
            "invalid RFC 1929 auth version".to_owned(),
        ));
    }
    let ulen = usize::from(head[1]);
    let mut uname = vec![0_u8; ulen];
    stream.read_exact(&mut uname).await?;

    let plen = usize::from(stream.read_u8().await?);
    let mut passwd = vec![0_u8; plen];
    stream.read_exact(&mut passwd).await?;

    let username = String::from_utf8(uname)
        .map_err(|_| ZurvanError::Protocol("non-UTF8 SOCKS5 username".to_owned()))?;
    let password = String::from_utf8(passwd)
        .map_err(|_| ZurvanError::Protocol("non-UTF8 SOCKS5 password".to_owned()))?;

    if auth.verify(&username, &password) {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(username)
    } else {
        stream.write_all(&[0x01, 0x01]).await?;
        Err(ZurvanError::Protocol(
            "SOCKS5 authentication failed".to_owned(),
        ))
    }
}

async fn read_socks5_address(stream: &mut BoxedStream, atyp: u8) -> Result<Address> {
    let host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_DOMAIN => {
            let len = usize::from(stream.read_u8().await?);
            let mut domain = vec![0_u8; len];
            stream.read_exact(&mut domain).await?;
            let host_str = String::from_utf8(domain)
                .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 SOCKS5 domain".to_owned()))?;
            Host::Domain(host_str)
        }
        ATYP_IPV6 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported SOCKS5 ATYP: {other:#x}"
            )));
        }
    };
    let port = stream.read_u16().await?;
    Ok(Address { host, port })
}

async fn write_socks5_reply(stream: &mut BoxedStream, rep: u8, bind: SocketAddr) -> Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.extend_from_slice(&[SOCKS5_VER, rep, 0x00]);
    match bind.ip() {
        IpAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&bind.port().to_be_bytes());
    stream.write_all(&buf).await?;
    Ok(())
}

pub fn decode_socks5_udp_packet(packet: &[u8]) -> Result<(Address, &[u8])> {
    if packet.len() < 4 {
        return Err(ZurvanError::Protocol(
            "SOCKS5 UDP packet too short".to_owned(),
        ));
    }
    if packet[2] != 0x00 {
        return Err(ZurvanError::Protocol(
            "SOCKS5 UDP fragmentation is not supported".to_owned(),
        ));
    }
    let atyp = packet[3];
    let (host, offset) = match atyp {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return Err(ZurvanError::Protocol(
                    "truncated SOCKS5 IPv4 UDP header".to_owned(),
                ));
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            (Host::Ip(IpAddr::V4(ip)), 8)
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return Err(ZurvanError::Protocol(
                    "truncated SOCKS5 domain UDP header".to_owned(),
                ));
            }
            let len = usize::from(packet[4]);
            if packet.len() < 5 + len + 2 {
                return Err(ZurvanError::Protocol(
                    "truncated SOCKS5 domain UDP payload".to_owned(),
                ));
            }
            let domain = std::str::from_utf8(&packet[5..5 + len])
                .map_err(|_| ZurvanError::InvalidAddress("invalid UTF-8 domain".to_owned()))?
                .to_owned();
            (Host::Domain(domain), 5 + len)
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return Err(ZurvanError::Protocol(
                    "truncated SOCKS5 IPv6 UDP header".to_owned(),
                ));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(octets))), 20)
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported SOCKS5 UDP ATYP: {other:#x}"
            )));
        }
    };

    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    Ok((Address { host, port }, &packet[offset + 2..]))
}

pub fn encode_socks5_udp_packet(addr: &Address, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match &addr.host {
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len())
                .map_err(|_| ZurvanError::InvalidAddress("domain exceeds 255 bytes".to_owned()))?;
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[derive(Debug)]
struct Socks5UdpConn {
    socket: Arc<UdpSocket>,
    expected_client_ip: IpAddr,
    client_udp_addr: Mutex<Option<SocketAddr>>,
}

impl PacketConn for Socks5UdpConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut raw = vec![0_u8; 65_535];
            loop {
                let (n, src) = self.socket.recv_from(&mut raw).await?;

                if src.ip() != self.expected_client_ip {
                    continue;
                }
                {
                    let mut guard = self.client_udp_addr.lock().await;
                    *guard = Some(src);
                }
                let (target, payload) = decode_socks5_udp_packet(&raw[..n])?;
                let copy_len = payload.len().min(buf.len());
                buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                return Ok((copy_len, target));
            }
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], src_addr: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let client = *self.client_udp_addr.lock().await;
            let Some(client_addr) = client else {
                return Err(ZurvanError::Protocol(
                    "SOCKS5 UDP reply attempted before first client packet".to_owned(),
                ));
            };
            let packet = encode_socks5_udp_packet(src_addr, buf)?;
            self.socket.send_to(&packet, client_addr).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(ZurvanError::Io)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
