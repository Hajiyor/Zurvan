use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Inbound, Network, Outbound, PacketConn,
    Result, SessionMeta, ZurvanError,
};
use zurvan_tls::{SniCertResolver, load_certified_key_from_pem};
use zurvan_transport::{
    QuicBiStream, QuicCongestionControl, QuicOptions, bind_quic_client, bind_quic_server,
};
use zurvan_tun::{TunNetStack, TunStackConfig, TunUdpSession};

use crate::inbound::SessionHandler;

pub const CAPSULE_DATAGRAM: u64 = 0x00;
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasqueCapsule {
    Datagram {
        context_id: u64,
        payload: Vec<u8>,
    },
    AddressAssign {
        request_id: u64,
        ip: IpAddr,
        prefix_len: u8,
    },
    AddressRequest {
        request_id: u64,
        ip: IpAddr,
        prefix_len: u8,
    },
    RouteAdvertisement {
        start_ip: IpAddr,
        end_ip: IpAddr,
        ip_protocol: u8,
    },
}

pub fn encode_quic_varint(val: u64, out: &mut BytesMut) -> Result<()> {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        out.put_u16((val as u16) | 0x4000);
    } else if val < (1 << 30) {
        out.put_u32((val as u32) | 0x8000_0000);
    } else if val < (1 << 62) {
        out.put_u64(val | 0xc000_0000_0000_0000);
    } else {
        return Err(ZurvanError::Protocol("QUIC varint overflow".into()));
    }
    Ok(())
}

pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = buf.first() else {
        return Err(ZurvanError::Protocol("truncated QUIC varint".into()));
    };
    let len = 1_usize << (first >> 6);
    if buf.len() < len {
        return Err(ZurvanError::Protocol("incomplete QUIC varint".into()));
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, buf[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => return Err(ZurvanError::Protocol("invalid QUIC varint length".into())),
    };
    Ok((val, len))
}

pub fn encode_masque_capsule(capsule: &MasqueCapsule) -> Result<Vec<u8>> {
    let mut body = BytesMut::new();
    let kind = match capsule {
        MasqueCapsule::Datagram {
            context_id,
            payload,
        } => {
            encode_quic_varint(*context_id, &mut body)?;
            body.put_slice(payload);
            CAPSULE_DATAGRAM
        }
        MasqueCapsule::AddressAssign {
            request_id,
            ip,
            prefix_len,
        } => {
            encode_quic_varint(*request_id, &mut body)?;
            match ip {
                IpAddr::V4(v4) => {
                    body.put_u8(4);
                    body.put_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    body.put_u8(6);
                    body.put_slice(&v6.octets());
                }
            }
            body.put_u8(*prefix_len);
            CAPSULE_ADDRESS_ASSIGN
        }
        MasqueCapsule::AddressRequest {
            request_id,
            ip,
            prefix_len,
        } => {
            encode_quic_varint(*request_id, &mut body)?;
            match ip {
                IpAddr::V4(v4) => {
                    body.put_u8(4);
                    body.put_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    body.put_u8(6);
                    body.put_slice(&v6.octets());
                }
            }
            body.put_u8(*prefix_len);
            CAPSULE_ADDRESS_REQUEST
        }
        MasqueCapsule::RouteAdvertisement {
            start_ip,
            end_ip,
            ip_protocol,
        } => {
            match (start_ip, end_ip) {
                (IpAddr::V4(s), IpAddr::V4(e)) => {
                    body.put_u8(4);
                    body.put_slice(&s.octets());
                    body.put_slice(&e.octets());
                }
                (IpAddr::V6(s), IpAddr::V6(e)) => {
                    body.put_u8(6);
                    body.put_slice(&s.octets());
                    body.put_slice(&e.octets());
                }
                _ => {
                    return Err(ZurvanError::Protocol(
                        "MASQUE route advertisement IP family mismatch".into(),
                    ));
                }
            }
            body.put_u8(*ip_protocol);
            CAPSULE_ROUTE_ADVERTISEMENT
        }
    };
    let mut out = BytesMut::with_capacity(16 + body.len());
    encode_quic_varint(kind, &mut out)?;
    encode_quic_varint(body.len() as u64, &mut out)?;
    out.put_slice(&body);
    Ok(out.to_vec())
}

#[allow(clippy::too_many_lines)]
pub fn decode_masque_capsule(buf: &[u8]) -> Result<(MasqueCapsule, usize)> {
    let (kind, n1) = decode_quic_varint(buf)?;
    let (len_u64, n2) = decode_quic_varint(&buf[n1..])?;
    let len = usize::try_from(len_u64)
        .map_err(|_| ZurvanError::Protocol("MASQUE capsule length overflow".into()))?;
    let start = n1 + n2;
    if buf.len() < start + len {
        return Err(ZurvanError::Protocol(
            "truncated MASQUE capsule body".into(),
        ));
    }
    let body = &buf[start..start + len];
    let capsule = match kind {
        CAPSULE_DATAGRAM => {
            let (context_id, c_len) = decode_quic_varint(body)?;
            MasqueCapsule::Datagram {
                context_id,
                payload: body[c_len..].to_vec(),
            }
        }
        CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST => {
            let (request_id, r_len) = decode_quic_varint(body)?;
            let rest = &body[r_len..];
            let Some(&ver) = rest.first() else {
                return Err(ZurvanError::Protocol("truncated MASQUE IP version".into()));
            };
            let (ip, prefix_idx) = match ver {
                4 => {
                    if rest.len() < 6 {
                        return Err(ZurvanError::Protocol("truncated MASQUE IPv4".into()));
                    }
                    (
                        IpAddr::V4(Ipv4Addr::new(rest[1], rest[2], rest[3], rest[4])),
                        5,
                    )
                }
                6 => {
                    if rest.len() < 18 {
                        return Err(ZurvanError::Protocol("truncated MASQUE IPv6".into()));
                    }
                    let mut oct = [0_u8; 16];
                    oct.copy_from_slice(&rest[1..17]);
                    (IpAddr::V6(Ipv6Addr::from(oct)), 17)
                }
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported MASQUE IP version: {other}"
                    )));
                }
            };
            let prefix_len = rest[prefix_idx];
            if kind == CAPSULE_ADDRESS_ASSIGN {
                MasqueCapsule::AddressAssign {
                    request_id,
                    ip,
                    prefix_len,
                }
            } else {
                MasqueCapsule::AddressRequest {
                    request_id,
                    ip,
                    prefix_len,
                }
            }
        }
        CAPSULE_ROUTE_ADVERTISEMENT => {
            let Some(&ver) = body.first() else {
                return Err(ZurvanError::Protocol("truncated MASQUE route".into()));
            };
            match ver {
                4 => {
                    if body.len() < 10 {
                        return Err(ZurvanError::Protocol("truncated MASQUE IPv4 route".into()));
                    }
                    let s = IpAddr::V4(Ipv4Addr::new(body[1], body[2], body[3], body[4]));
                    let e = IpAddr::V4(Ipv4Addr::new(body[5], body[6], body[7], body[8]));
                    MasqueCapsule::RouteAdvertisement {
                        start_ip: s,
                        end_ip: e,
                        ip_protocol: body[9],
                    }
                }
                6 => {
                    if body.len() < 34 {
                        return Err(ZurvanError::Protocol("truncated MASQUE IPv6 route".into()));
                    }
                    let mut s_oct = [0_u8; 16];
                    let mut e_oct = [0_u8; 16];
                    s_oct.copy_from_slice(&body[1..17]);
                    e_oct.copy_from_slice(&body[17..33]);
                    MasqueCapsule::RouteAdvertisement {
                        start_ip: IpAddr::V6(Ipv6Addr::from(s_oct)),
                        end_ip: IpAddr::V6(Ipv6Addr::from(e_oct)),
                        ip_protocol: body[33],
                    }
                }
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported MASQUE route IP version: {other}"
                    )));
                }
            }
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unknown MASQUE capsule type: {other}"
            )));
        }
    };
    Ok((capsule, start + len))
}

pub fn encode_http3_ip_datagram(
    quarter_stream_id: u64,
    context_id: u64,
    ip_pkt: &[u8],
) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(16 + ip_pkt.len());
    encode_quic_varint(quarter_stream_id, &mut out)?;
    encode_quic_varint(context_id, &mut out)?;
    out.put_slice(ip_pkt);
    Ok(out.freeze())
}

pub fn decode_http3_ip_datagram(datagram: &[u8]) -> Result<(u64, u64, &[u8])> {
    let (quarter_stream_id, n1) = decode_quic_varint(datagram)?;
    let (context_id, n2) = decode_quic_varint(&datagram[n1..])?;
    Ok((quarter_stream_id, context_id, &datagram[n1 + n2..]))
}

#[derive(Debug, Clone)]
pub struct MasqueOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub sni: String,
    pub uri_template: String,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Ipv6Addr,
    pub mtu: u16,
    pub connect_timeout: Duration,
}

impl Default for MasqueOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "masque".to_owned(),
            server: "consumer-masque.cloudflareclient.com".to_owned(),
            server_port: 443,
            sni: "consumer-masque.cloudflareclient.com".to_owned(),
            uri_template: "/.well-known/masque/ip/*/*/".to_owned(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            local_ipv6: Ipv6Addr::new(0x2606, 0x4700, 0x110, 0, 0, 0, 0, 2),
            mtu: 1280,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug)]
pub struct MasqueOutbound {
    config: MasqueOutboundConfig,
    connection: Mutex<Option<quinn::Connection>>,
}

impl MasqueOutbound {
    pub fn new(config: MasqueOutboundConfig) -> Self {
        Self {
            config,
            connection: Mutex::new(None),
        }
    }

    pub const fn config(&self) -> &MasqueOutboundConfig {
        &self.config
    }

    async fn get_or_connect(&self) -> Result<quinn::Connection> {
        let mut guard = self.connection.lock().await;
        if let Some(ref conn) = *guard
            && conn.close_reason().is_none()
        {
            return Ok(conn.clone());
        }
        let addrs = zurvan_net::resolve_host_cached(
            &self.config.server,
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let remote = addrs[0];
        let bind_addr = if remote.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let opts = QuicOptions {
            alpn: vec![b"h3".to_vec()],
            congestion: QuicCongestionControl::Bbr,
            ..QuicOptions::default()
        };
        let endpoint = bind_quic_client(bind_addr, None, &opts)?;
        let conn = tokio::time::timeout(
            self.config.connect_timeout,
            endpoint
                .connect(remote, &self.config.sni)
                .map_err(|e| ZurvanError::Protocol(format!("MASQUE QUIC connect: {e}")))?,
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "masque_quic_connect",
            duration: self.config.connect_timeout,
        })?
        .map_err(|e| ZurvanError::Protocol(format!("MASQUE QUIC handshake: {e}")))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("MASQUE control stream: {e}")))?;
        let assign_req = encode_masque_capsule(&MasqueCapsule::AddressRequest {
            request_id: 0,
            ip: IpAddr::V4(self.config.local_ipv4),
            prefix_len: 32,
        })?;
        send.write_all(&assign_req)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("MASQUE capsule write: {e}")))?;
        let mut resp_buf = vec![0_u8; 256];
        let n = tokio::time::timeout(self.config.connect_timeout, recv.read(&mut resp_buf))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "masque_address_assign",
                duration: self.config.connect_timeout,
            })?
            .map_err(|e| ZurvanError::Protocol(format!("MASQUE capsule read: {e}")))?
            .ok_or(ZurvanError::Closed("MASQUE server closed control stream"))?;
        let (capsule, _) = decode_masque_capsule(&resp_buf[..n])?;
        if !matches!(capsule, MasqueCapsule::AddressAssign { .. }) {
            return Err(ZurvanError::Protocol(format!(
                "expected MASQUE AddressAssign capsule, got {capsule:?}"
            )));
        }
        *guard = Some(conn.clone());
        drop(guard);
        Ok(conn)
    }
}

struct MasquePacketConn {
    conn: quinn::Connection,
    local_addr: SocketAddr,
}

impl PacketConn for MasquePacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let dgram = self
                .conn
                .read_datagram()
                .await
                .map_err(|e| ZurvanError::Protocol(format!("MASQUE datagram recv: {e}")))?;
            let (_, _, payload) = decode_http3_ip_datagram(&dgram)?;
            let take = payload.len().min(buf.len());
            buf[..take].copy_from_slice(&payload[..take]);
            Ok((take, Address::from_socket_addr(self.local_addr)))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let frame = encode_http3_ip_datagram(0, 0, buf)?;
            self.conn
                .send_datagram(frame)
                .map_err(|e| ZurvanError::Protocol(format!("MASQUE datagram send: {e}")))?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let conn = self.get_or_connect().await?;
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| ZurvanError::Protocol(format!("MASQUE CONNECT stream: {e}")))?;
            let uri_hdr = if self.config.uri_template.is_empty() {
                "/.well-known/masque/ip/*/*/".to_owned()
            } else {
                self.config.uri_template.clone()
            };
            let target_line = format!(
                "CONNECT {} HTTP/3\r\nX-Masque-Uri-Template: {uri_hdr}\r\nX-Masque-Mtu: {}\r\n\r\n",
                meta.destination, self.config.mtu
            );
            send.write_all(target_line.as_bytes())
                .await
                .map_err(|e| ZurvanError::Protocol(format!("MASQUE CONNECT write: {e}")))?;
            let mut resp_buf = Vec::with_capacity(128);
            let mut byte = [0_u8; 1];
            let mut got_end = false;
            while resp_buf.len() < 4096 {
                match recv
                    .read(&mut byte)
                    .await
                    .map_err(|e| ZurvanError::Protocol(format!("MASQUE CONNECT response: {e}")))?
                {
                    Some(1) => {
                        resp_buf.push(byte[0]);
                        if resp_buf.ends_with(b"\r\n\r\n") {
                            got_end = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if !got_end {
                return Err(ZurvanError::Protocol(
                    "MASQUE CONNECT response truncated".into(),
                ));
            }
            let status_line = String::from_utf8_lossy(&resp_buf);
            let status = status_line
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if !(200..300).contains(&status) {
                return Err(ZurvanError::Protocol(format!(
                    "MASQUE CONNECT rejected with status {status}"
                )));
            }
            Ok(Box::new(QuicBiStream::new(send, recv)) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let conn = self.get_or_connect().await?;
            Ok(Box::new(MasquePacketConn {
                conn,
                local_addr: SocketAddr::new(IpAddr::V4(self.config.local_ipv4), 0),
            }) as BoxedPacketConn)
        })
    }
}

#[derive(Debug, Clone)]
pub struct MasqueInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

pub struct MasqueInbound {
    config: MasqueInboundConfig,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for MasqueInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl MasqueInbound {
    pub const fn new(config: MasqueInboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        Self { config, handler }
    }
}

struct MasqueServerUdpConn {
    peer: SocketAddr,
    target: Address,
    session: Mutex<TunUdpSession>,
}

impl PacketConn for MasqueServerUdpConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut guard = self.session.lock().await;
            let Some(pkt) = guard.recv().await else {
                return Err(ZurvanError::Closed("MASQUE UDP session closed"));
            };
            let take = pkt.len().min(buf.len());
            buf[..take].copy_from_slice(&pkt[..take]);
            Ok((take, self.target.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let guard = self.session.lock().await;
            guard.send_reply(buf).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.peer)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

impl Inbound for MasqueInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let ck = load_certified_key_from_pem(&self.config.cert_pem, &self.config.key_pem)?;
            let resolver = SniCertResolver::new(Some(ck), std::collections::HashMap::new());
            let opts = QuicOptions {
                alpn: vec![b"h3".to_vec()],
                congestion: QuicCongestionControl::Bbr,
                ..QuicOptions::default()
            };
            let endpoint = bind_quic_server(self.config.bind_addr, resolver, &opts)?;
            info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                "MASQUE CONNECT-IP inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    incoming = endpoint.accept() => {
                        let Some(inc) = incoming else { break };
                        let handler = Arc::clone(&self.handler);
                        let tag = self.config.tag.clone();
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = inc.await else { return };
                            let peer = conn.remote_address();
                            let (stack, channels) = TunNetStack::new(TunStackConfig {
                                tcp_mss: 1200,
                                ..TunStackConfig::default()
                            });
                            let stack = Arc::new(stack);
                            let eg_conn = conn.clone();
                            let mut egress_rx = channels.egress_packets;
                            tokio::spawn(async move {
                                while let Some(pkt) = egress_rx.recv().await {
                                    if let Ok(dgram) = encode_http3_ip_datagram(0, 0, &pkt) {
                                        let _ = eg_conn.send_datagram(dgram);
                                    }
                                }
                            });
                            let tcp_handler = Arc::clone(&handler);
                            let tcp_tag = tag.clone();
                            let tcp_cancel = conn_cancel.clone();
                            let mut tcp_rx = channels.tcp_accept;
                            tokio::spawn(async move {
                                while let Some(stream) = tcp_rx.recv().await {
                                    let h = Arc::clone(&tcp_handler);
                                    let c = tcp_cancel.clone();
                                    let meta = SessionMeta::new(
                                        Network::Tcp,
                                        stream.peer_addr(),
                                        Address::from_socket_addr(stream.target_addr()),
                                        tcp_tag.as_str(),
                                    );
                                    let ttag = tcp_tag.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) = h.handle_tcp(meta, Box::new(stream), c).await {
                                            debug!(tag = %ttag, error = %err, "MASQUE tun TCP session ended");
                                        }
                                    });
                                }
                            });
                            let udp_handler = Arc::clone(&handler);
                            let udp_tag = tag.clone();
                            let udp_cancel = conn_cancel.clone();
                            let mut udp_rx = channels.udp_accept;
                            tokio::spawn(async move {
                                while let Some(session) = udp_rx.recv().await {
                                    let h = Arc::clone(&udp_handler);
                                    let c = udp_cancel.clone();
                                    let target = Address::from_socket_addr(session.target_addr());
                                    let meta = SessionMeta::new(
                                        Network::Udp,
                                        session.peer_addr(),
                                        target.clone(),
                                        udp_tag.as_str(),
                                    );
                                    let pkt_conn = Box::new(MasqueServerUdpConn {
                                        peer,
                                        target,
                                        session: Mutex::new(session),
                                    });
                                    let utag = udp_tag.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) = h.handle_udp(meta, pkt_conn, c).await {
                                            debug!(tag = %utag, error = %err, "MASQUE tun UDP session ended");
                                        }
                                    });
                                }
                            });
                            let bi_conn = conn.clone();
                            let bi_handler = Arc::clone(&handler);
                            let bi_tag = tag.clone();
                            let bi_cancel = conn_cancel.clone();
                            tokio::spawn(async move {
                                while let Ok((mut send, mut recv)) = bi_conn.accept_bi().await {
                                    let h = Arc::clone(&bi_handler);
                                    let t = bi_tag.clone();
                                    let c = bi_cancel.clone();
                                    tokio::spawn(async move {
                                        let mut head = vec![0_u8; 4096];
                                        let Ok(Some(n)) = recv.read(&mut head).await else { return };
                                        let slice = &head[..n];
                                        if let Ok((capsule, _)) = decode_masque_capsule(slice) {
                                            if let MasqueCapsule::AddressRequest {
                                                request_id,
                                                ip,
                                                prefix_len,
                                            } = capsule
                                                && let Ok(reply) = encode_masque_capsule(
                                                    &MasqueCapsule::AddressAssign {
                                                        request_id,
                                                        ip,
                                                        prefix_len,
                                                    },
                                                )
                                            {
                                                let _ = send.write_all(&reply).await;
                                            }
                                            return;
                                        }
                                        let Some(sep) = slice.windows(4).position(|w| w == b"\r\n\r\n") else {
                                            let _ = send.write_all(b"HTTP/3 400 Bad Request\r\n\r\n").await;
                                            return;
                                        };
                                        let req_head = String::from_utf8_lossy(&slice[..sep]);
                                        let mut parts = req_head.lines().next().unwrap_or_default().split_whitespace();
                                        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
                                            let _ = send.write_all(b"HTTP/3 400 Bad Request\r\n\r\n").await;
                                            return;
                                        };
                                        if !method.eq_ignore_ascii_case("CONNECT") {
                                            let _ = send.write_all(b"HTTP/3 405 Method Not Allowed\r\n\r\n").await;
                                            return;
                                        }
                                        let Ok(dest) = target.parse::<Address>() else {
                                            let _ = send.write_all(b"HTTP/3 400 Bad Request\r\n\r\n").await;
                                            return;
                                        };
                                        if send.write_all(b"HTTP/3 200 OK\r\n\r\n").await.is_err() {
                                            return;
                                        }
                                        let bi = QuicBiStream::new(send, recv);
                                        let leftover = &slice[sep + 4..];
                                        let stream: BoxedStream = if leftover.is_empty() {
                                            Box::new(bi)
                                        } else {
                                            Box::new(crate::inbound::PrefixedStream::new(
                                                leftover.to_vec(),
                                                bi,
                                            ))
                                        };
                                        let meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                        if let Err(err) = h.handle_tcp(meta, stream, c).await {
                                            debug!(tag = %t, %peer, error = %err, "MASQUE CONNECT session ended");
                                        }
                                    });
                                }
                            });
                            while let Ok(dgram) = conn.read_datagram().await {
                                if let Ok((_, _, ip_pkt)) = decode_http3_ip_datagram(&dgram) {
                                    let _ = stack.ingest_packet(ip_pkt);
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
