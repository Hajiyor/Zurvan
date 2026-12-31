use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use zurvan_common::{Result, ZurvanError};
use zurvan_net::{TcpDialer, TcpDialerOptions, UdpSocketFactory, UdpSocketOptions};
use zurvan_tls::{TlsClient, TlsClientOptions};

use crate::dns_tunnel::codec::{
    DnsRecordType, build_dns_query, encode_query_name, extract_dns_response_payload,
};

pub trait DnsPacketExchange: Send + Sync + std::fmt::Debug {
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
}

#[derive(Clone)]
pub enum DnsResolverEndpoint {
    Udp(SocketAddr),
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Dot {
        addr: SocketAddr,
        sni: String,
    },
    Doq {
        addr: SocketAddr,
        sni: String,
    },
    Doh3 {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Custom {
        label: String,
        exchange: Arc<dyn DnsPacketExchange>,
    },
}

impl std::fmt::Debug for DnsResolverEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(a) => write!(f, "udp://{a}"),
            Self::Doh { url, .. } | Self::Doh3 { url, .. } => write!(f, "{url}"),
            Self::Dot { addr, sni } => write!(f, "tls://{sni}@{addr}"),
            Self::Doq { addr, sni } => write!(f, "quic://{sni}@{addr}"),
            Self::Custom { label, .. } => write!(f, "custom://{label}"),
        }
    }
}

impl DnsResolverEndpoint {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Some(rest) = s.strip_prefix("udp://") {
            let addr = parse_host_port(rest, 53)?;
            return Ok(Self::Udp(addr));
        }
        if let Some(rest) = s.strip_prefix("https://") {
            let (host, port, path) = parse_https_url(rest, 443)?;
            return Ok(Self::Doh {
                url: s.to_owned(),
                host,
                port,
                path,
            });
        }
        if let Some(rest) = s.strip_prefix("h3://") {
            let (host, port, path) = parse_https_url(rest, 443)?;
            return Ok(Self::Doh3 {
                url: s.to_owned(),
                host,
                port,
                path,
            });
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let (sni, addr) = parse_tls_target(rest, 853)?;
            return Ok(Self::Dot { addr, sni });
        }
        if let Some(rest) = s.strip_prefix("quic://") {
            let (sni, addr) = parse_tls_target(rest, 853)?;
            return Ok(Self::Doq { addr, sni });
        }
        let addr = parse_host_port(s, 53)?;
        Ok(Self::Udp(addr))
    }

    pub async fn exchange(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        match self {
            Self::Udp(addr) => exchange_udp(*addr, query, timeout).await,
            Self::Doh {
                host, port, path, ..
            } => exchange_doh(host, *port, path, query, timeout).await,
            Self::Doh3 {
                host, port, path, ..
            } => exchange_doh3(host, *port, path, query, timeout).await,
            Self::Dot { addr, sni } => exchange_dot(*addr, sni, query, timeout).await,
            Self::Doq { addr, sni } => exchange_doq(*addr, sni, query, timeout).await,
            Self::Custom { exchange, .. } => {
                tokio::time::timeout(timeout, exchange.exchange(query))
                    .await
                    .map_err(|_| ZurvanError::Timeout {
                        operation: "dns_tunnel_exchange",
                        duration: timeout,
                    })?
            }
        }
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    let with_port = if raw.contains(':') {
        raw.to_owned()
    } else {
        format!("{raw}:{default_port}")
    };
    with_port
        .parse::<SocketAddr>()
        .map_err(|e| ZurvanError::InvalidAddress(format!("invalid resolver '{raw}': {e}")))
}

fn parse_tls_target(raw: &str, default_port: u16) -> Result<(String, SocketAddr)> {
    let trimmed = raw.trim_end_matches('/');
    if let Some((sni, addr_str)) = trimmed.split_once('@') {
        let addr = parse_host_port(addr_str, default_port)?;
        return Ok((sni.to_owned(), addr));
    }
    let addr = parse_host_port(trimmed, default_port)?;
    Ok((addr.ip().to_string(), addr))
}

fn parse_https_url(rest: &str, default_port: u16) -> Result<(String, u16, String)> {
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/dns-query".to_owned()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_owned(), port_num)
        } else {
            (authority.trim_matches(['[', ']']).to_owned(), default_port)
        }
    } else {
        (authority.trim_matches(['[', ']']).to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(ZurvanError::InvalidAddress(
            "empty DoH resolver host".into(),
        ));
    }
    Ok((host, port, path))
}

async fn exchange_udp(addr: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    if query.len() < 2 {
        return Err(ZurvanError::Protocol(
            "DNS query shorter than 2 bytes".into(),
        ));
    }
    let expected_tx = [query[0], query[1]];
    let bind_addr = if addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocketFactory::new(UdpSocketOptions::default()).bind_tokio(bind_addr)?;
    sock.send_to(query, addr).await?;
    let mut buf = vec![0_u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(ZurvanError::Timeout {
                operation: "dns_udp_exchange",
                duration: timeout,
            });
        };
        let (n, src) = tokio::time::timeout(remaining, sock.recv_from(&mut buf))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "dns_udp_exchange",
                duration: timeout,
            })??;
        if src == addr && n >= 2 && buf[0] == expected_tx[0] && buf[1] == expected_tx[1] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn exchange_dot(
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let tcp = TcpDialer::new(TcpDialerOptions::default())
            .connect(addr)
            .await?;
        let tls_client = TlsClient::new(TlsClientOptions {
            alpn: vec![b"dot".to_vec()],
            ..TlsClientOptions::default()
        })?;
        let mut tls = tls_client.connect(tcp, sni).await?;
        let len = (query.len() as u16).to_be_bytes();
        tls.write_all(&len).await?;
        tls.write_all(query).await?;
        tls.flush().await?;
        let mut rlen = [0_u8; 2];
        tls.read_exact(&mut rlen).await?;
        let resp_len = u16::from_be_bytes(rlen) as usize;
        let mut resp = vec![0_u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok(resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_dot_exchange",
            duration: timeout,
        })?
}

async fn exchange_doh(
    host: &str,
    port: u16,
    path: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let addr = tokio::net::lookup_host((host, port))
            .await?
            .next()
            .ok_or_else(|| ZurvanError::InvalidAddress(format!("cannot resolve DoH '{host}'")))?;
        let tcp = TcpDialer::new(TcpDialerOptions::default())
            .connect(addr)
            .await?;
        let tls_client = TlsClient::new(TlsClientOptions {
            alpn: vec![b"http/1.1".to_vec()],
            ..TlsClientOptions::default()
        })?;
        let mut tls = tls_client.connect(tcp, host).await?;
        let b64 = URL_SAFE_NO_PAD.encode(query);
        let sep = if path.contains('?') { '&' } else { '?' };
        let req = format!(
            "GET {path}{sep}dns={b64} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut raw = Vec::with_capacity(2048);
        tls.take(128 * 1024).read_to_end(&mut raw).await?;
        let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(ZurvanError::Protocol("malformed DoH HTTP response".into()));
        };
        let head = std::str::from_utf8(&raw[..hdr_end])
            .map_err(|_| ZurvanError::Protocol("non-UTF8 DoH HTTP response header".into()))?;
        let status_line = head.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(ZurvanError::Protocol(format!(
                "DoH HTTP request failed with status '{status_line}'"
            )));
        }
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().ok();
                }
            }
        }
        let body = &raw[hdr_end + 4..];
        if is_chunked {
            decode_chunked_body(body)
        } else if let Some(cl) = content_length {
            if body.len() < cl {
                return Err(ZurvanError::Protocol("truncated DoH HTTP body".into()));
            }
            Ok(body[..cl].to_vec())
        } else {
            Ok(body.to_vec())
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_doh_exchange",
            duration: timeout,
        })?
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(ZurvanError::Protocol("malformed chunked DoH body".into()));
        };
        let size_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| ZurvanError::Protocol("invalid chunk size encoding".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| ZurvanError::Protocol("invalid hex chunk size in DoH body".into()))?;
        data = &data[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err(ZurvanError::Protocol("truncated chunked DoH data".into()));
        }
        if out.len().saturating_add(size) > 128 * 1024 {
            return Err(ZurvanError::Protocol(
                "DoH chunked body exceeds 128 KiB".into(),
            ));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn push_quic_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        let v = (value as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < 1_073_741_824 {
        let v = (value as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = value | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

async fn read_quic_varint(recv: &mut quinn::RecvStream) -> Result<Option<u64>> {
    let mut first = [0_u8; 1];
    match recv.read(&mut first).await {
        Ok(None | Some(0)) => return Ok(None),
        Ok(Some(_)) => {}
        Err(e) => {
            return Err(ZurvanError::Protocol(format!(
                "DoH3 varint read error: {e}"
            )));
        }
    }
    let tag = first[0] >> 6;
    let total = 1_usize << tag;
    let mut val = u64::from(first[0] & 0x3f);
    if total > 1 {
        let mut rest = [0_u8; 7];
        recv.read_exact(&mut rest[..total - 1])
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 varint tail error: {e}")))?;
        for &b in &rest[..total - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(Some(val))
}

fn push_qpack_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, mut value: usize) {
    let max_first = (1_usize << prefix_bits) - 1;
    if value < max_first {
        out.push(high_mask | (value as u8));
        return;
    }
    out.push(high_mask | (max_first as u8));
    value -= max_first;
    while value >= 128 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn push_qpack_literal_name_ref(out: &mut Vec<u8>, static_idx: usize, value: &[u8]) {
    push_qpack_prefixed_int(out, 4, 0x50, static_idx);
    push_qpack_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn push_qpack_literal_pair(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    push_qpack_prefixed_int(out, 3, 0x20, name.len());
    out.extend_from_slice(name);
    push_qpack_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn build_h3_doh_headers_frame(host: &str, path: &str, body_len: usize) -> Vec<u8> {
    let mut block = Vec::with_capacity(128);
    block.push(0x00);
    block.push(0x00);
    block.push(0xd4);
    block.push(0xd7);
    push_qpack_literal_name_ref(&mut block, 0, host.as_bytes());
    push_qpack_literal_name_ref(&mut block, 1, path.as_bytes());
    push_qpack_literal_pair(&mut block, b"content-type", b"application/dns-message");
    push_qpack_literal_pair(&mut block, b"accept", b"application/dns-message");
    let len_str = body_len.to_string();
    push_qpack_literal_name_ref(&mut block, 4, len_str.as_bytes());

    let mut frame = Vec::with_capacity(8 + block.len());
    push_quic_varint(&mut frame, 0x01);
    push_quic_varint(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    frame
}

fn h3_headers_status_is_error(block: &[u8]) -> bool {
    if block.len() < 3 {
        return false;
    }
    let body = &block[2..];
    for &b in body {
        if (b & 0xc0) == 0xc0 {
            let idx = b & 0x3f;
            if idx == 25 {
                return false;
            }
            if matches!(idx, 24 | 26 | 27 | 28 | 63) {
                return true;
            }
        }
    }
    false
}

async fn exchange_doh3(
    host: &str,
    port: u16,
    path: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let addr = tokio::net::lookup_host((host, port))
            .await?
            .next()
            .ok_or_else(|| ZurvanError::InvalidAddress(format!("cannot resolve DoH3 '{host}'")))?;
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let opts = crate::quic::QuicOptions {
            alpn: vec![b"h3".to_vec()],
            ..crate::quic::QuicOptions::default()
        };
        let ep = crate::quic::bind_quic_client(bind_addr, None, &opts)?;
        let conn = ep
            .connect(addr, host)
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 connect error: {e}")))?
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 handshake error: {e}")))?;

        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 control stream error: {e}")))?;
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 SETTINGS write error: {e}")))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 open_bi error: {e}")))?;
        let headers_frame = build_h3_doh_headers_frame(host, path, query.len());
        let mut data_frame = Vec::with_capacity(8 + query.len());
        push_quic_varint(&mut data_frame, 0x00);
        push_quic_varint(&mut data_frame, query.len() as u64);
        data_frame.extend_from_slice(query);

        send.write_all(&headers_frame)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 HEADERS write error: {e}")))?;
        send.write_all(&data_frame)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoH3 DATA write error: {e}")))?;
        let _ = send.finish();

        let mut dns_resp = Vec::new();
        while let Some(frame_type) = read_quic_varint(&mut recv).await? {
            let Some(frame_len) = read_quic_varint(&mut recv).await? else {
                break;
            };
            if frame_len > 128 * 1024 {
                return Err(ZurvanError::Protocol("DoH3 frame exceeds 128 KiB".into()));
            }
            let mut payload = vec![0_u8; frame_len as usize];
            if frame_len > 0 {
                recv.read_exact(&mut payload)
                    .await
                    .map_err(|e| ZurvanError::Protocol(format!("DoH3 frame read error: {e}")))?;
            }
            match frame_type {
                0x00 => {
                    if dns_resp.len().saturating_add(payload.len()) > 128 * 1024 {
                        return Err(ZurvanError::Protocol(
                            "DoH3 response exceeds 128 KiB".into(),
                        ));
                    }
                    dns_resp.extend_from_slice(&payload);
                }
                0x01 if h3_headers_status_is_error(&payload) => {
                    return Err(ZurvanError::Protocol(
                        "DoH3 server returned non-2xx status".into(),
                    ));
                }
                _ => {}
            }
        }
        if dns_resp.is_empty() {
            return Err(ZurvanError::Protocol("empty DoH3 DNS response".into()));
        }
        Ok(dns_resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_doh3_exchange",
            duration: timeout,
        })?
}

async fn exchange_doq(
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let opts = crate::quic::QuicOptions {
            alpn: vec![b"doq".to_vec()],
            ..crate::quic::QuicOptions::default()
        };
        let ep = crate::quic::bind_quic_client(bind_addr, None, &opts)?;
        let conn = ep
            .connect(addr, sni)
            .map_err(|e| ZurvanError::Protocol(format!("DoQ connect error: {e}")))?
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ handshake error: {e}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ open_bi error: {e}")))?;
        send.write_all(&(query.len() as u16).to_be_bytes())
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ write len error: {e}")))?;
        send.write_all(query)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ write query error: {e}")))?;
        let _ = send.finish();
        let mut rlen = [0_u8; 2];
        recv.read_exact(&mut rlen)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ read len error: {e}")))?;
        let len = u16::from_be_bytes(rlen) as usize;
        let mut resp = vec![0_u8; len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ read resp error: {e}")))?;
        Ok(resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_doq_exchange",
            duration: timeout,
        })?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolverSchedule {
    #[default]
    LowestRtt,
    RoundRobin,
    Multipath,
    Duplicate,
}

#[derive(Debug)]
struct ResolverHealth {
    endpoint: DnsResolverEndpoint,
    ewma_rtt_us: AtomicU64,
    consecutive_failures: AtomicUsize,
    blacklisted_until: Mutex<Option<Instant>>,
}

impl ResolverHealth {
    fn new(endpoint: DnsResolverEndpoint) -> Self {
        Self {
            endpoint,
            ewma_rtt_us: AtomicU64::new(50_000),
            consecutive_failures: AtomicUsize::new(0),
            blacklisted_until: Mutex::new(None),
        }
    }

    async fn is_available(&self) -> bool {
        let guard = self.blacklisted_until.lock().await;
        match *guard {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    fn record_success(&self, rtt: Duration) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let sample = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
        let next = (prev * 7 + sample) / 8;
        self.ewma_rtt_us.store(next.max(100), Ordering::Relaxed);
    }

    async fn record_failure(&self) {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= 3 {
            let backoff_secs = (1_u64 << (fails - 3).min(4)).min(16);
            *self.blacklisted_until.lock().await =
                Some(Instant::now() + Duration::from_secs(backoff_secs));
        }
    }
}

#[derive(Debug)]
pub struct ResolverPool {
    resolvers: Vec<Arc<ResolverHealth>>,
    schedule: ResolverSchedule,
    timeout: Duration,
    rr_cursor: AtomicUsize,
}

impl ResolverPool {
    pub fn new(
        endpoints: Vec<DnsResolverEndpoint>,
        schedule: ResolverSchedule,
        timeout: Duration,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(ZurvanError::Other(
                "DNS tunnel resolver pool cannot be empty".into(),
            ));
        }
        Ok(Self {
            resolvers: endpoints
                .into_iter()
                .map(|e| Arc::new(ResolverHealth::new(e)))
                .collect(),
            schedule,
            timeout,
            rr_cursor: AtomicUsize::new(0),
        })
    }

    pub fn len(&self) -> usize {
        self.resolvers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.resolvers.is_empty()
    }

    async fn pick_one(&self) -> Arc<ResolverHealth> {
        let mut available = Vec::with_capacity(self.resolvers.len());
        for r in &self.resolvers {
            if r.is_available().await {
                available.push(Arc::clone(r));
            }
        }
        let candidates = if available.is_empty() {
            self.resolvers.clone()
        } else {
            available
        };
        match self.schedule {
            ResolverSchedule::LowestRtt => candidates
                .into_iter()
                .min_by_key(|r| r.ewma_rtt_us.load(Ordering::Relaxed))
                .unwrap_or_else(|| Arc::clone(&self.resolvers[0])),
            ResolverSchedule::RoundRobin
            | ResolverSchedule::Multipath
            | ResolverSchedule::Duplicate => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                Arc::clone(&candidates[idx])
            }
        }
    }

    pub async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
        if matches!(self.schedule, ResolverSchedule::Duplicate) && self.resolvers.len() >= 2 {
            return self.exchange_concurrent(query).await;
        }
        let attempts = self.resolvers.len().min(3);
        let mut last_err = None;
        for _ in 0..attempts {
            let target = self.pick_one().await;
            let start = Instant::now();
            match target.endpoint.exchange(query, self.timeout).await {
                Ok(resp) => {
                    target.record_success(start.elapsed());
                    return Ok(resp);
                }
                Err(err) => {
                    target.record_failure().await;
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ZurvanError::Other("all DNS resolvers failed".into())))
    }

    async fn exchange_concurrent(&self, query: &[u8]) -> Result<Vec<u8>> {
        let count = 2.min(self.resolvers.len());
        let start_idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let mut join_set = tokio::task::JoinSet::new();
        for offset in 0..count {
            let r = Arc::clone(&self.resolvers[(start_idx + offset) % self.resolvers.len()]);
            let q = Bytes::copy_from_slice(query);
            let timeout = self.timeout;
            join_set.spawn(async move {
                let start = Instant::now();
                let res = r.endpoint.exchange(&q, timeout).await;
                if res.is_ok() {
                    r.record_success(start.elapsed());
                } else {
                    r.record_failure().await;
                }
                res
            });
        }
        let mut last_err = None;
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(resp)) => {
                    join_set.abort_all();
                    return Ok(resp);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {}
            }
        }
        Err(last_err.unwrap_or_else(|| ZurvanError::Other("all DNS resolvers failed".into())))
    }

    pub async fn probe_resolver_capabilities(
        endpoint: &DnsResolverEndpoint,
        domain: &str,
        timeout: Duration,
    ) -> ResolverProbeReport {
        let mut supported_rr = Vec::new();
        let mut best_rtt = None;
        for rr in [
            DnsRecordType::Txt,
            DnsRecordType::Cname,
            DnsRecordType::A,
            DnsRecordType::Aaaa,
            DnsRecordType::Null,
        ] {
            let Ok(qname) = encode_query_name(b"zurvan-probe", domain, 253, false) else {
                continue;
            };
            let Ok(q) = build_dns_query(0x1337, &qname, rr, 1232) else {
                continue;
            };
            let start = Instant::now();
            if let Ok(resp) = endpoint.exchange(&q, timeout).await
                && let Ok((rid, payload)) = extract_dns_response_payload(&resp, rr, domain)
                && rid == 0x1337
                && !payload.is_empty()
            {
                let elapsed = start.elapsed();
                best_rtt = Some(best_rtt.map_or(elapsed, |prev: Duration| prev.min(elapsed)));
                supported_rr.push(rr);
            }
        }
        let mut max_qname = 63_usize;
        for candidate in [101_usize, 180, 253] {
            let payload_len =
                crate::dns_tunnel::codec::max_upstream_payload_bytes(domain, candidate).min(120);
            if payload_len == 0 {
                continue;
            }
            let probe = vec![0x5a_u8; payload_len];
            if let Ok(qname) = encode_query_name(&probe, domain, candidate, false)
                && let Ok(q) = build_dns_query(0x1338, &qname, DnsRecordType::Txt, 1232)
                && let Ok(resp) = endpoint.exchange(&q, timeout).await
                && let Ok((rid, _)) =
                    extract_dns_response_payload(&resp, DnsRecordType::Txt, domain)
                && rid == 0x1338
            {
                max_qname = candidate;
            }
        }
        ResolverProbeReport {
            endpoint: format!("{endpoint:?}"),
            supported_rr,
            max_qname_len: max_qname,
            rtt_ms: best_rtt.map(|d| d.as_secs_f64() * 1000.0),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolverProbeReport {
    pub endpoint: String,
    pub supported_rr: Vec<DnsRecordType>,
    pub max_qname_len: usize,
    pub rtt_ms: Option<f64>,
}
