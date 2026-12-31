use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use zurvan_common::{Address, BoxedStream, Network, Outbound, Result, SessionMeta, ZurvanError};
use zurvan_config::{OutboundConfig, OutboundSettings};
use zurvan_tls::{TlsClient, TlsClientOptions};

use crate::outbound::OutboundManager;

pub const DEFAULT_PING_URL: &str = "http://www.gstatic.com/generate_204";

#[derive(Debug, Clone, Serialize)]
pub struct TcpPingResult {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub sent: usize,
    pub received: usize,
    pub min_ms: Option<u64>,
    pub avg_ms: Option<u64>,
    pub max_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RealDelayResult {
    pub tag: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPingUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedPingUrl {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(ZurvanError::Other(format!(
                "ping URL '{raw}' must start with http:// or https://"
            )));
        };

        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/".to_owned()),
        };

        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(bracket_end) = authority.find(']') {
            let h = authority[..=bracket_end]
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let port_part = authority[bracket_end + 1..].strip_prefix(':');
            let p = match port_part {
                Some(ps) => ps.parse::<u16>().map_err(|e| {
                    ZurvanError::Other(format!("invalid ping URL port '{ps}': {e}"))
                })?,
                None => default_port,
            };
            (h, p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .map_err(|e| ZurvanError::Other(format!("invalid ping URL port '{ps}': {e}")))?;
            (h.to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        };

        if host.is_empty()
            || host.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'@')
            || !path.starts_with('/')
            || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(ZurvanError::Other(format!(
                "ping URL '{raw}' contains invalid characters"
            )));
        }

        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }
}

pub fn extract_outbound_endpoint(ob: &OutboundConfig) -> Option<(String, u16)> {
    match &ob.settings {
        OutboundSettings::Vless {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Vmess {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Socks {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Http {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Trojan {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Shadowsocks {
            server,
            server_port,
            ..
        }
        | OutboundSettings::AnyTls {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Hysteria2 {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Tuic {
            server,
            server_port,
            ..
        }
        | OutboundSettings::WireGuard {
            server,
            server_port,
            ..
        }
        | OutboundSettings::ShadowTls {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Ssh {
            server,
            server_port,
            ..
        } => Some((server.clone(), *server_port)),
        _ => None,
    }
}

pub async fn tcp_ping(
    tag: impl Into<String>,
    server: impl Into<String>,
    port: u16,
    timeout: Duration,
    count: usize,
) -> TcpPingResult {
    let tag = tag.into();
    let server = server.into();
    let samples = count.clamp(1, 20);
    let timeout = timeout.clamp(Duration::from_millis(100), Duration::from_secs(30));

    let addrs = match zurvan_net::resolve_host_cached(&server, port, timeout).await {
        Ok(a) => a,
        Err(err) => {
            return TcpPingResult {
                tag,
                server,
                port,
                sent: samples,
                received: 0,
                min_ms: None,
                avg_ms: None,
                max_ms: None,
                error: Some(err.to_string()),
            };
        }
    };
    let Some(&target) = addrs.first() else {
        return TcpPingResult {
            tag,
            server,
            port,
            sent: samples,
            received: 0,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            error: Some("DNS resolution returned no addresses".to_owned()),
        };
    };
    let dialer = zurvan_net::TcpDialer::new(zurvan_net::TcpDialerOptions {
        nodelay: true,
        fwmark: zurvan_net::default_outbound_fwmark(),
        connect_timeout: Some(timeout),
        ..zurvan_net::TcpDialerOptions::default()
    });

    let mut rtts = Vec::with_capacity(samples);
    let mut last_err = None;

    for _ in 0..samples {
        let start = Instant::now();
        match dialer.connect(target).await {
            Ok(_stream) => {
                let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                rtts.push(elapsed_ms.max(1));
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }
    }

    if rtts.is_empty() {
        TcpPingResult {
            tag,
            server,
            port,
            sent: samples,
            received: 0,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            error: last_err.or_else(|| Some("connection failed".to_owned())),
        }
    } else {
        let min_ms = rtts.iter().copied().min();
        let max_ms = rtts.iter().copied().max();
        let sum: u64 = rtts.iter().sum();
        let avg_ms = Some(sum / (rtts.len() as u64));
        TcpPingResult {
            tag,
            server,
            port,
            sent: samples,
            received: rtts.len(),
            min_ms,
            avg_ms,
            max_ms,
            error: None,
        }
    }
}

#[allow(clippy::too_many_lines)]
pub async fn real_delay_ping(
    outbound: &dyn Outbound,
    url: &str,
    timeout: Duration,
) -> RealDelayResult {
    let tag = outbound.tag().to_owned();
    let parsed = match ParsedPingUrl::parse(url) {
        Ok(p) => p,
        Err(err) => {
            return RealDelayResult {
                tag,
                url: url.to_owned(),
                status_code: None,
                rtt_ms: None,
                error: Some(err.to_string()),
            };
        }
    };

    let dest = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        Address::from_socket_addr(SocketAddr::new(ip, parsed.port))
    } else {
        Address::from_domain(parsed.host.clone(), parsed.port)
    };
    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        dest,
        "ping",
    );

    let probe = async {
        let first_start = Instant::now();
        let raw_stream = outbound.dial_tcp(&meta).await?;
        let mut stream: BoxedStream = if parsed.tls {
            let tls_client = TlsClient::new(TlsClientOptions {
                alpn: vec![b"http/1.1".to_vec()],
                ..TlsClientOptions::default()
            })?;
            Box::new(tls_client.connect(raw_stream, &parsed.host).await?)
        } else {
            raw_stream
        };

        let host_hdr = if (parsed.tls && parsed.port == 443) || (!parsed.tls && parsed.port == 80) {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };

        let warmup_req = format!(
            "HEAD {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: zurvan-ping/0.1\r\nConnection: keep-alive\r\n\r\n",
            parsed.path
        );
        stream
            .write_all(warmup_req.as_bytes())
            .await
            .map_err(ZurvanError::Io)?;
        stream.flush().await.map_err(ZurvanError::Io)?;

        let first_head = read_http_headers(&mut stream).await?;
        let first_code = parse_http_status_code(&first_head)?;
        let first_rtt = u64::try_from(first_start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);

        if first_head
            .to_ascii_lowercase()
            .contains("connection: close")
        {
            return Ok::<(u16, u64), ZurvanError>((first_code, first_rtt));
        }

        let rtt_start = Instant::now();
        let probe_req = format!(
            "HEAD {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: zurvan-ping/0.1\r\nConnection: close\r\n\r\n",
            parsed.path
        );
        if stream.write_all(probe_req.as_bytes()).await.is_ok()
            && stream.flush().await.is_ok()
            && let Ok(second_head) = read_http_headers(&mut stream).await
            && let Ok(second_code) = parse_http_status_code(&second_head)
        {
            let unified_rtt = u64::try_from(rtt_start.elapsed().as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            return Ok((second_code, unified_rtt));
        }

        Ok((first_code, first_rtt))
    };

    match tokio::time::timeout(timeout, probe).await {
        Ok(Ok((code, rtt))) => RealDelayResult {
            tag,
            url: url.to_owned(),
            status_code: Some(code),
            rtt_ms: Some(rtt),
            error: None,
        },
        Ok(Err(err)) => RealDelayResult {
            tag,
            url: url.to_owned(),
            status_code: None,
            rtt_ms: None,
            error: Some(err.to_string()),
        },
        Err(_) => RealDelayResult {
            tag,
            url: url.to_owned(),
            status_code: None,
            rtt_ms: None,
            error: Some(format!("timeout after {}ms", timeout.as_millis())),
        },
    }
}

async fn read_http_headers(stream: &mut BoxedStream) -> Result<String> {
    let mut acc = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    while acc.len() < 4096 {
        let n = stream.read(&mut chunk).await.map_err(ZurvanError::Io)?;
        if n == 0 {
            break;
        }
        acc.extend_from_slice(&chunk[..n]);
        if acc.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if acc.is_empty() {
        return Err(ZurvanError::Closed("empty HTTP response from probe target"));
    }
    Ok(String::from_utf8_lossy(&acc).into_owned())
}

fn parse_http_status_code(response_head: &str) -> Result<u16> {
    let line = response_head.lines().next().unwrap_or_default();
    let mut parts = line.split_whitespace();
    let _proto = parts.next();
    let code_str = parts
        .next()
        .ok_or_else(|| ZurvanError::Protocol(format!("malformed HTTP status line: '{line}'")))?;
    code_str
        .parse::<u16>()
        .map_err(|e| ZurvanError::Protocol(format!("invalid HTTP status code '{code_str}': {e}")))
}

pub async fn ping_outbounds_tcp(
    outbounds: &[OutboundConfig],
    timeout: Duration,
    count: usize,
    concurrency: usize,
) -> Vec<TcpPingResult> {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for ob in outbounds {
        if let Some((server, port)) = extract_outbound_endpoint(ob) {
            let tag = ob.tag.clone();
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                tcp_ping(tag, server, port, timeout, count).await
            });
        }
    }

    let mut results = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(r) = res {
            results.push(r);
        }
    }
    results.sort_by_key(|r| r.avg_ms.unwrap_or(u64::MAX));
    results
}

pub async fn ping_outbounds_real_delay(
    manager: Arc<OutboundManager>,
    tags: Vec<String>,
    url: String,
    timeout: Duration,
    concurrency: usize,
) -> Vec<RealDelayResult> {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for tag in tags {
        let Some(ob) = manager.get(&tag) else {
            continue;
        };
        let url_clone = url.clone();
        let permit_sem = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            real_delay_ping(ob.as_ref(), &url_clone, timeout).await
        });
    }

    let mut results = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(r) = res {
            results.push(r);
        }
    }
    results.sort_by_key(|r| r.rtt_ms.unwrap_or(u64::MAX));
    results
}
