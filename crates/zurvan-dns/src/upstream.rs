use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use zurvan_common::{Address, BoxFuture, Dialer, Result, ZurvanError};

use crate::fakeip::FakeIpPool;

pub fn build_query(domain: &str, record_type: RecordType, ecs: Option<IpNet>) -> Result<Message> {
    let mut fqdn = domain.trim_end_matches('.').to_owned();
    fqdn.push('.');
    let name = Name::from_str(&fqdn).map_err(|err| {
        ZurvanError::InvalidAddress(format!("invalid DNS name '{domain}': {err}"))
    })?;

    let mut msg = Message::new();
    msg.set_id(fastrand_id());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, record_type));

    if let Some(subnet) = ecs {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        let client_subnet = ClientSubnet::new(subnet.network(), subnet.prefix_len(), 0);
        edns.options_mut().insert(EdnsOption::Subnet(client_subnet));
        msg.set_edns(edns);
    }

    Ok(msg)
}

pub fn extract_ips_and_ttl(resp: &Message) -> (Vec<IpAddr>, Duration, bool) {
    if resp.response_code() == ResponseCode::NXDomain {
        return (Vec::new(), Duration::from_secs(60), true);
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for answer in resp.answers() {
        let ttl = answer.ttl();
        match answer.data() {
            RData::A(a) => {
                ips.push(IpAddr::V4(a.0));
                min_ttl = min_ttl.min(ttl);
            }
            RData::AAAA(aaaa) => {
                ips.push(IpAddr::V6(aaaa.0));
                min_ttl = min_ttl.min(ttl);
            }
            _ => {}
        }
    }

    let ttl_secs = if min_ttl == u32::MAX {
        60
    } else {
        u64::from(min_ttl)
    };
    (ips, Duration::from_secs(ttl_secs), false)
}

pub trait DnsUpstream: Send + Sync + 'static {
    fn tag(&self) -> &str;

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>>;
}

#[derive(Debug, Clone)]
pub struct UdpUpstream {
    tag: String,
    server: SocketAddr,
    timeout: Duration,
}

impl UdpUpstream {
    pub fn new(tag: impl Into<String>, server: SocketAddr, timeout: Duration) -> Self {
        Self {
            tag: tag.into(),
            server,
            timeout,
        }
    }
}

impl DnsUpstream for UdpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let bind_addr = if self.server.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(self.server).await?;
            socket.send(&wire).await?;

            let mut buf = vec![0_u8; 4096];
            let expected_id = query.id();
            let expected_q = query.queries().first().map(|q| (q.name(), q.query_type()));
            let resp = tokio::time::timeout(self.timeout, async {
                loop {
                    let n = socket.recv(&mut buf).await?;
                    if let Ok(msg) = Message::from_bytes(&buf[..n])
                        && msg.id() == expected_id
                        && msg.message_type() == hickory_proto::op::MessageType::Response
                        && expected_q.is_none_or(|(name, qtype)| {
                            msg.queries()
                                .first()
                                .is_none_or(|mq| mq.name() == name && mq.query_type() == qtype)
                        })
                    {
                        return Ok::<Message, ZurvanError>(msg);
                    }
                }
            })
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "dns udp query",
                duration: self.timeout,
            })??;

            Ok(resp)
        })
    }
}

pub struct TcpUpstream {
    tag: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl std::fmt::Debug for TcpUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstream")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl TcpUpstream {
    pub fn new(
        tag: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            dialer,
            timeout,
        }
    }
}

impl DnsUpstream for TcpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let mut stream = self.dialer.dial_tcp(&self.server).await?;
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(&wire).await?;
                let resp_len = usize::from(stream.read_u16().await?);
                let mut buf = vec![0_u8; resp_len];
                stream.read_exact(&mut buf).await?;
                Message::from_bytes(&buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns tcp query",
                    duration: self.timeout,
                })?
        })
    }
}

pub struct DoHUpstream {
    tag: String,
    host: String,
    path: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    use_tls: bool,
}

impl std::fmt::Debug for DoHUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoHUpstream")
            .field("tag", &self.tag)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DoHUpstream {
    pub fn new(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            host: host.into(),
            path: path.into(),
            server,
            dialer,
            timeout,
            use_tls: false,
        }
    }

    pub fn new_tls(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            host: host.into(),
            path: path.into(),
            server,
            dialer,
            timeout,
            use_tls: true,
        }
    }
}

fn shared_root_cert_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

const MAX_DOH_RESPONSE_BYTES: u64 = 128 * 1024;

fn make_dns_tls_client_config(alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ZurvanError::Protocol(format!("DNS TLS config init failed: {err}")))?
        .with_root_certificates(shared_root_cert_store())
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| (*a).to_vec()).collect();
    Ok(Arc::new(cfg))
}

fn build_dns_tls_client_config(alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
    static H1_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static DOT_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static DOQ_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static H3_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

    match alpn {
        [b"http/1.1"] => {
            if let Some(cfg) = H1_CFG.get() {
                return Ok(Arc::clone(cfg));
            }
            let cfg = make_dns_tls_client_config(&[b"http/1.1"])?;
            Ok(Arc::clone(H1_CFG.get_or_init(|| cfg)))
        }
        [b"dot"] => {
            if let Some(cfg) = DOT_CFG.get() {
                return Ok(Arc::clone(cfg));
            }
            let cfg = make_dns_tls_client_config(&[b"dot"])?;
            Ok(Arc::clone(DOT_CFG.get_or_init(|| cfg)))
        }
        [b"doq"] => {
            if let Some(cfg) = DOQ_CFG.get() {
                return Ok(Arc::clone(cfg));
            }
            let cfg = make_dns_tls_client_config(&[b"doq"])?;
            Ok(Arc::clone(DOQ_CFG.get_or_init(|| cfg)))
        }
        [b"h3"] => {
            if let Some(cfg) = H3_CFG.get() {
                return Ok(Arc::clone(cfg));
            }
            let cfg = make_dns_tls_client_config(&[b"h3"])?;
            Ok(Arc::clone(H3_CFG.get_or_init(|| cfg)))
        }
        other => make_dns_tls_client_config(other),
    }
}

fn decode_chunked_body(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ZurvanError::Protocol(
                "malformed DoH chunked encoding".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(&data[pos..pos + rel_end])
            .map_err(|_| ZurvanError::Protocol("invalid DoH chunk size".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ZurvanError::Protocol(format!("invalid DoH chunk size '{size_hex}'")))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| ZurvanError::Protocol("DoH chunk length overflow".to_owned()))?;
        if end + 2 > data.len() {
            return Err(ZurvanError::Protocol(
                "truncated DoH chunk payload".to_owned(),
            ));
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
    Ok(out)
}

fn parse_doh_http_response(raw: &[u8]) -> Result<Vec<u8>> {
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ZurvanError::Protocol(
            "malformed DoH HTTP response".to_owned(),
        ));
    };
    let head = std::str::from_utf8(&raw[..pos])
        .map_err(|_| ZurvanError::Protocol("invalid DoH HTTP headers".to_owned()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ZurvanError::Protocol("missing DoH HTTP status line".to_owned()))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            ZurvanError::Protocol(format!("malformed DoH HTTP status line '{status_line}'"))
        })?;
    if !(200..300).contains(&status_code) {
        return Err(ZurvanError::Protocol(format!(
            "DoH HTTP error status {status_code}"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            let v = val.trim();
            if n.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().ok();
            } else if n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_raw = &raw[pos + 4..];
    if chunked {
        return decode_chunked_body(body_raw);
    }
    if let Some(len) = content_length {
        if body_raw.len() < len {
            return Err(ZurvanError::Protocol(
                "truncated DoH HTTP response body".to_owned(),
            ));
        }
        return Ok(body_raw[..len].to_vec());
    }
    Ok(body_raw.to_vec())
}

fn quic_bind_addr(server: SocketAddr) -> SocketAddr {
    if server.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1_usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn encode_qpack_prefixed_int(prefix_bits: u8, mask_bits: u8, val: usize, out: &mut Vec<u8>) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask_bits | (val as u8));
    } else {
        out.push(mask_bits | (max_prefix as u8));
        let mut rem = val - max_prefix;
        while rem >= 128 {
            out.push(((rem as u8) & 0x7F) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn encode_qpack_string(s: &[u8], out: &mut Vec<u8>) {
    encode_qpack_prefixed_int(7, 0x00, s.len(), out);
    out.extend_from_slice(s);
}

fn encode_qpack_literal_name(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    encode_qpack_prefixed_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name);
    encode_qpack_string(value, out);
}

fn encode_qpack_static_name(index: usize, value: &[u8], out: &mut Vec<u8>) {
    encode_qpack_prefixed_int(4, 0x50, index, out);
    encode_qpack_string(value, out);
}

fn build_h3_settings_stream() -> Vec<u8> {
    let mut payload = Vec::new();
    encode_quic_varint(0x01, &mut payload);
    encode_quic_varint(0x00, &mut payload);
    encode_quic_varint(0x07, &mut payload);
    encode_quic_varint(0x00, &mut payload);

    let mut out = Vec::with_capacity(2 + payload.len());
    encode_quic_varint(0x00, &mut out);
    encode_quic_varint(0x04, &mut out);
    encode_quic_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(&payload);
    out
}

fn build_h3_doh_request(host: &str, path: &str, wire: &[u8]) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00, 0xD4, 0xD7];
    encode_qpack_static_name(0, host.as_bytes(), &mut qpack);
    encode_qpack_static_name(1, path.as_bytes(), &mut qpack);
    encode_qpack_literal_name(b"content-type", b"application/dns-message", &mut qpack);
    encode_qpack_literal_name(b"accept", b"application/dns-message", &mut qpack);
    let len_str = wire.len().to_string();
    encode_qpack_literal_name(b"content-length", len_str.as_bytes(), &mut qpack);

    let mut out = Vec::with_capacity(qpack.len() + wire.len() + 16);
    encode_quic_varint(0x01, &mut out);
    encode_quic_varint(qpack.len() as u64, &mut out);
    out.extend_from_slice(&qpack);
    encode_quic_varint(0x00, &mut out);
    encode_quic_varint(wire.len() as u64, &mut out);
    out.extend_from_slice(wire);
    out
}

fn parse_h3_doh_response(raw: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0_usize;
    let mut body = Vec::new();
    let mut saw_headers = false;
    while pos < raw.len() {
        let Some((frame_type, c1)) = decode_quic_varint(&raw[pos..]) else {
            break;
        };
        pos += c1;
        let Some((frame_len, c2)) = decode_quic_varint(&raw[pos..]) else {
            return Err(ZurvanError::Protocol(
                "truncated H3 frame length".to_owned(),
            ));
        };
        pos += c2;
        let frame_len = usize::try_from(frame_len)
            .map_err(|_| ZurvanError::Protocol("H3 frame length overflow".to_owned()))?;
        let end = pos
            .checked_add(frame_len)
            .ok_or_else(|| ZurvanError::Protocol("H3 frame bounds overflow".to_owned()))?;
        if end > raw.len() {
            return Err(ZurvanError::Protocol(
                "truncated H3 frame payload".to_owned(),
            ));
        }
        let payload = &raw[pos..end];
        pos = end;
        match frame_type {
            0x00 => body.extend_from_slice(payload),
            0x01 => {
                if payload.len() >= 3 && payload[0] == 0x00 && payload[1] == 0x00 {
                    let b = payload[2];
                    // RFC 9204 QPACK static table :status entries (1-byte 0xC0|idx):
                    // 24=103, 25=200, 26=304(0xDA), 27=404(0xDB), 28=503(0xDC);
                    // extended 0xFF + cont: 63=100, 64=204, 65=206, 66=302, 67=400, 68=403, 69=421, 70=425, 71=500
                    let non_2xx = matches!(b, 0xD8 | 0xDA..=0xDC)
                        || (b == 0xFF
                            && payload
                                .get(3)
                                .is_some_and(|&c| c == 0 || matches!(c, 3..=8)));
                    if non_2xx {
                        return Err(ZurvanError::Protocol("DoH3 HTTP non-2xx status".to_owned()));
                    }
                }
                saw_headers = true;
            }
            _ => {}
        }
    }
    if !saw_headers || body.is_empty() {
        return Err(ZurvanError::Protocol(
            "incomplete H3 DoH response".to_owned(),
        ));
    }
    Ok(body)
}

async fn exchange_doh3(
    sock_addr: SocketAddr,
    host: &str,
    path: &str,
    wire: &[u8],
    timeout: Duration,
) -> Result<Message> {
    let fut = async {
        let tls_cfg = build_dns_tls_client_config(&[b"h3"])?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ZurvanError::Other(format!("DoH3 QUIC config failed: {e}")))?;
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut endpoint =
            quinn::Endpoint::client(quic_bind_addr(sock_addr)).map_err(ZurvanError::Io)?;
        endpoint.set_default_client_config(client_cfg);
        let conn = endpoint
            .connect(sock_addr, host)
            .map_err(|e| ZurvanError::Other(format!("DoH3 connect failed: {e}")))?
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 handshake failed: {e}")))?;

        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 open_uni failed: {e}")))?;
        let settings = build_h3_settings_stream();
        ctrl.write_all(&settings)
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 settings write failed: {e}")))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 open_bi failed: {e}")))?;
        let req_frames = build_h3_doh_request(host, path, wire);
        send.write_all(&req_frames)
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 request write failed: {e}")))?;
        let _ = send.finish();

        let resp_raw = recv
            .read_to_end(65_536)
            .await
            .map_err(|e| ZurvanError::Other(format!("DoH3 response read failed: {e}")))?;
        conn.close(0x0100_u32.into(), b"done");

        let body = parse_h3_doh_response(&resp_raw)?;
        Message::from_bytes(&body)
            .map_err(|err| ZurvanError::Protocol(format!("DoH3 DNS decode failed: {err}")))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns doh3 query",
            duration: timeout,
        })?
}

fn parse_server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| ZurvanError::Protocol(format!("invalid TLS server name '{host}'")))
}

impl DnsUpstream for DoHUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            if self.host.is_empty()
                || self.host.bytes().any(|b| b <= 0x20 || b == 0x7f)
                || !self.path.starts_with('/')
                || self.path.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err(ZurvanError::Protocol(
                    "invalid DoH host or path header characters".to_owned(),
                ));
            }
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let req = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.path,
                self.host,
                wire.len()
            );

            let fut = async {
                let raw_stream = self.dialer.dial_tcp(&self.server).await?;
                let mut raw = Vec::new();
                if self.use_tls {
                    let tls_cfg = build_dns_tls_client_config(&[b"http/1.1"])?;
                    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                    let sni = parse_server_name(&self.host)?;
                    let mut tls_stream = connector
                        .connect(sni, raw_stream)
                        .await
                        .map_err(ZurvanError::Io)?;
                    tls_stream.write_all(req.as_bytes()).await?;
                    tls_stream.write_all(&wire).await?;
                    tls_stream.flush().await?;
                    tls_stream
                        .take(MAX_DOH_RESPONSE_BYTES + 1)
                        .read_to_end(&mut raw)
                        .await?;
                } else {
                    let mut stream = raw_stream;
                    stream.write_all(req.as_bytes()).await?;
                    stream.write_all(&wire).await?;
                    stream
                        .take(MAX_DOH_RESPONSE_BYTES + 1)
                        .read_to_end(&mut raw)
                        .await?;
                }
                if raw.len() as u64 > MAX_DOH_RESPONSE_BYTES {
                    return Err(ZurvanError::Protocol(
                        "DoH HTTP response exceeds size limit".to_owned(),
                    ));
                }
                let body = parse_doh_http_response(&raw)?;
                Message::from_bytes(&body)
                    .map_err(|err| ZurvanError::Protocol(format!("DoH DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns doh query",
                    duration: self.timeout,
                })?
        })
    }
}

pub struct DoTUpstream {
    tag: String,
    server_name: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for DoTUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoTUpstream")
            .field("tag", &self.tag)
            .field("server_name", &self.server_name)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl DoTUpstream {
    pub fn new(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Result<Self> {
        let tls_config = build_dns_tls_client_config(&[b"dot"])?;
        Ok(Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            dialer,
            tls_config,
            timeout,
        })
    }

    pub fn with_tls_config(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        tls_config: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            dialer,
            tls_config,
            timeout,
        }
    }
}

impl DnsUpstream for DoTUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let tcp = self.dialer.dial_tcp(&self.server).await?;
                let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls_config));
                let sni = parse_server_name(&self.server_name)?;
                let mut tls = connector.connect(sni, tcp).await.map_err(ZurvanError::Io)?;
                tls.write_all(&len.to_be_bytes()).await?;
                tls.write_all(&wire).await?;
                tls.flush().await?;
                let resp_len = usize::from(tls.read_u16().await?);
                let mut buf = vec![0_u8; resp_len];
                tls.read_exact(&mut buf).await?;
                Message::from_bytes(&buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DoT DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns dot query",
                    duration: self.timeout,
                })?
        })
    }
}

pub struct DoQUpstream {
    tag: String,
    server_name: String,
    server: SocketAddr,
    timeout: Duration,
}

impl std::fmt::Debug for DoQUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoQUpstream")
            .field("tag", &self.tag)
            .field("server_name", &self.server_name)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl DoQUpstream {
    pub fn new(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: SocketAddr,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            timeout,
        }
    }
}

impl DnsUpstream for DoQUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let mut doq_query = query.clone();
            let orig_id = doq_query.id();
            doq_query.set_id(0);
            let wire = doq_query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DoQ encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let tls_cfg = build_dns_tls_client_config(&[b"doq"])?;
                let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
                    .map_err(|e| ZurvanError::Other(format!("DoQ QUIC config failed: {e}")))?;
                let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                let bind_addr = quic_bind_addr(self.server);
                let mut endpoint = quinn::Endpoint::client(bind_addr).map_err(ZurvanError::Io)?;
                endpoint.set_default_client_config(client_cfg);
                let conn = endpoint
                    .connect(self.server, &self.server_name)
                    .map_err(|e| ZurvanError::Other(format!("DoQ connect failed: {e}")))?
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ handshake failed: {e}")))?;

                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ open_bi failed: {e}")))?;
                send.write_all(&len.to_be_bytes())
                    .await
                    .map_err(|e| ZurvanError::Other(e.to_string()))?;
                send.write_all(&wire)
                    .await
                    .map_err(|e| ZurvanError::Other(e.to_string()))?;
                let _ = send.finish();

                let mut len_buf = [0_u8; 2];
                recv.read_exact(&mut len_buf)
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ read len failed: {e}")))?;
                let resp_len = usize::from(u16::from_be_bytes(len_buf));
                let mut resp_buf = vec![0_u8; resp_len];
                recv.read_exact(&mut resp_buf)
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ read body failed: {e}")))?;
                conn.close(0_u32.into(), b"done");

                let mut msg = Message::from_bytes(&resp_buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DoQ decode failed: {err}")))?;
                msg.set_id(orig_id);
                Ok(msg)
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns doq query",
                    duration: self.timeout,
                })?
        })
    }
}

pub struct DoH3Upstream {
    tag: String,
    host: String,
    path: String,
    fallback_doh: DoHUpstream,
    server_addr: Option<SocketAddr>,
    timeout: Duration,
}

impl std::fmt::Debug for DoH3Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoH3Upstream")
            .field("tag", &self.tag)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DoH3Upstream {
    pub fn new(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        server_addr: Option<SocketAddr>,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        let tag_s = tag.into();
        let host_s = host.into();
        let path_s = path.into();
        let fallback_doh = DoHUpstream::new_tls(
            tag_s.clone(),
            host_s.clone(),
            path_s.clone(),
            server,
            dialer,
            timeout,
        );
        Self {
            tag: tag_s,
            host: host_s,
            path: path_s,
            fallback_doh,
            server_addr,
            timeout,
        }
    }
}

impl DnsUpstream for DoH3Upstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            if let Some(sock_addr) = self.server_addr {
                let wire = query
                    .to_bytes()
                    .map_err(|err| ZurvanError::Protocol(format!("DoH3 encode failed: {err}")))?;
                if let Ok(resp) =
                    exchange_doh3(sock_addr, &self.host, &self.path, &wire, self.timeout).await
                {
                    return Ok(resp);
                }
            }
            self.fallback_doh.exchange(query).await
        })
    }
}

#[derive(Debug)]
pub struct FakeIpUpstream {
    tag: String,
    pool: Arc<FakeIpPool>,
}

impl FakeIpUpstream {
    pub fn new(tag: impl Into<String>, pool: Arc<FakeIpPool>) -> Self {
        Self {
            tag: tag.into(),
            pool,
        }
    }
}

impl DnsUpstream for FakeIpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let mut resp = Message::new();
            resp.set_id(query.id());
            resp.set_message_type(MessageType::Response);
            resp.set_op_code(OpCode::Query);
            resp.set_recursion_desired(true);
            resp.set_recursion_available(true);

            for q in query.queries() {
                resp.add_query(q.clone());
                let domain = q.name().to_utf8();
                match q.query_type() {
                    RecordType::A => {
                        let ip = self.pool.assign_v4(&domain);
                        resp.add_answer(Record::from_rdata(q.name().clone(), 1, RData::A(A(ip))));
                    }
                    RecordType::AAAA => {
                        if let Some(ip) = self.pool.assign_v6(&domain) {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                1,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            Ok(resp)
        })
    }
}

pub fn answer_fakeip_dns_packet(pool: &FakeIpPool, raw_query: &[u8]) -> Result<Option<Vec<u8>>> {
    let query = Message::from_bytes(raw_query)
        .map_err(|err| ZurvanError::Protocol(format!("DNS query decode failed: {err}")))?;
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(true);
    resp.set_recursion_available(true);

    let mut answered = false;
    for q in query.queries() {
        resp.add_query(q.clone());
        let domain = q.name().to_utf8();
        match q.query_type() {
            RecordType::A => {
                let ip = pool.assign_v4(&domain);
                resp.add_answer(Record::from_rdata(q.name().clone(), 1, RData::A(A(ip))));
                answered = true;
            }
            RecordType::AAAA => {
                if let Some(ip) = pool.assign_v6(&domain) {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        1,
                        RData::AAAA(AAAA(ip)),
                    ));
                    answered = true;
                }
            }
            _ => {}
        }
    }
    if !answered {
        return Ok(None);
    }
    let bytes = resp
        .to_bytes()
        .map_err(|err| ZurvanError::Protocol(format!("DNS response encode failed: {err}")))?;
    Ok(Some(bytes))
}

#[derive(Debug, Clone)]
pub struct SystemUpstream {
    tag: String,
}

impl SystemUpstream {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

impl DnsUpstream for SystemUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let mut resp = Message::new();
            resp.set_id(query.id());
            resp.set_message_type(MessageType::Response);
            resp.set_recursion_desired(true);
            resp.set_recursion_available(true);

            for q in query.queries() {
                resp.add_query(q.clone());
                let host = q.name().to_utf8();
                let clean = host.trim_end_matches('.');
                let resolved = match tokio::net::lookup_host((clean, 0)).await {
                    Ok(addrs) => addrs,
                    Err(err) if is_dns_not_found_error(&err) => {
                        resp.set_response_code(ResponseCode::NXDomain);
                        continue;
                    }
                    Err(err) => return Err(ZurvanError::Io(err)),
                };
                for sock in resolved {
                    match (q.query_type(), sock.ip()) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::AAAA(AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Ok(resp)
        })
    }
}

fn is_dns_not_found_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("name or service not known")
        || msg.contains("no such host")
        || msg.contains("failed to lookup address information")
        || msg.contains("nodename nor servname")
        || msg.contains("non-recoverable failure in name resolution")
        || msg.contains("host not found")
}

fn fastrand_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT_ID: AtomicU16 = AtomicU16::new(1);
    let mut buf = [0_u8; 2];
    if rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut buf)
        .is_ok()
    {
        return u16::from_ne_bytes(buf);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| d.as_nanos() as u64);
    let mixed = nanos ^ (nanos >> 16) ^ (nanos >> 32);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    seq.wrapping_mul(0x9E37) ^ (mixed as u16)
}
