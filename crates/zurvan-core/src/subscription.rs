use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zurvan_common::{BoxedStream, Result, ZurvanError};
use zurvan_config::{
    Config, InboundConfig, InboundSettings, OutboundConfig, OutboundSettings, RouteConfig,
    parse_subscription,
};
use zurvan_route::{CompileSummary, RuleSetCompiler, compile_to_zrs_file};
use zurvan_tls::{TlsClient, TlsClientOptions};

use crate::ping::ParsedPingUrl;

const MAX_FETCH_BYTES: u64 = 32 * 1024 * 1024;

pub async fn fetch_url_bytes(url: &str, timeout: Duration) -> Result<Vec<u8>> {
    let mut current = url.to_owned();
    let mut ever_tls = false;
    for _ in 0..5 {
        let parsed = ParsedPingUrl::parse(&current)?;
        if ever_tls && !parsed.tls {
            return Err(ZurvanError::Protocol(format!(
                "refusing HTTPS-to-HTTP redirect downgrade to '{current}'"
            )));
        }
        ever_tls |= parsed.tls;
        let raw_tcp = zurvan_net::connect_tcp_host(&parsed.host, parsed.port, timeout).await?;
        let mut stream: BoxedStream = if parsed.tls {
            let tls_client = TlsClient::new(TlsClientOptions {
                alpn: vec![b"http/1.1".to_vec()],
                ..TlsClientOptions::default()
            })?;
            Box::new(tls_client.connect(raw_tcp, &parsed.host).await?)
        } else {
            Box::new(raw_tcp)
        };

        let host_hdr = if (parsed.tls && parsed.port == 443) || (!parsed.tls && parsed.port == 80) {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Zurvan/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path,
            env!("CARGO_PKG_VERSION")
        );

        let response = tokio::time::timeout(timeout, async {
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            let mut raw = Vec::with_capacity(16 * 1024);
            stream
                .take(MAX_FETCH_BYTES + 1)
                .read_to_end(&mut raw)
                .await
                .map_err(ZurvanError::Io)?;
            if raw.len() as u64 > MAX_FETCH_BYTES {
                return Err(ZurvanError::Protocol(format!(
                    "HTTP response from '{current}' exceeds {MAX_FETCH_BYTES} byte limit"
                )));
            }
            Ok::<Vec<u8>, ZurvanError>(raw)
        })
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "http fetch",
            duration: timeout,
        })??;

        let Some(split_pos) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(ZurvanError::Protocol(format!(
                "malformed HTTP response from '{current}'"
            )));
        };
        let headers_str = String::from_utf8_lossy(&response[..split_pos]);
        let body_raw = &response[split_pos + 4..];

        let status_code = headers_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = headers_str.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("location") {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
        {
            current = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc
            } else {
                let scheme = if parsed.tls { "https" } else { "http" };
                let sep = if loc.starts_with('/') { "" } else { "/" };
                format!("{scheme}://{host_hdr}{sep}{loc}")
            };
            continue;
        }

        if !(200..300).contains(&status_code) {
            return Err(ZurvanError::Protocol(format!(
                "HTTP {status_code} fetching '{current}'"
            )));
        }

        let is_chunked = headers_str.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        if is_chunked {
            return decode_chunked_body(body_raw);
        }
        return Ok(body_raw.to_vec());
    }

    Err(ZurvanError::Protocol(format!(
        "too many redirects fetching '{url}'"
    )))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|e| ZurvanError::Protocol(format!("invalid chunk size utf8: {e}")))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| ZurvanError::Protocol(format!("invalid chunk size '{size_str}': {e}")))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            return Err(ZurvanError::Protocol("truncated chunked HTTP body".into()));
        }
        if out.len().saturating_add(size) as u64 > MAX_FETCH_BYTES {
            return Err(ZurvanError::Protocol(
                "chunked HTTP body exceeds size limit".into(),
            ));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

pub async fn fetch_subscription_outbounds(
    url: &str,
    timeout: Duration,
) -> Result<Vec<OutboundConfig>> {
    let bytes = fetch_url_bytes(url, timeout).await?;
    let text = String::from_utf8(bytes)
        .map_err(|e| ZurvanError::Protocol(format!("subscription is not valid UTF-8: {e}")))?;
    parse_subscription(&text).map_err(|e| ZurvanError::Other(e.to_string()))
}

pub fn build_subscription_config(nodes: Vec<OutboundConfig>, listen: &str, port: u16) -> Config {
    let mut node_tags = Vec::with_capacity(nodes.len());
    let mut outbounds = Vec::with_capacity(nodes.len() + 4);

    let mut seen = std::collections::HashSet::new();
    for (idx, mut ob) in nodes.into_iter().enumerate() {
        let base = if ob.tag.trim().is_empty() {
            format!("node-{}", idx + 1)
        } else {
            ob.tag.trim().to_owned()
        };
        let mut unique = base.clone();
        let mut n = 2_usize;
        while !seen.insert(unique.clone()) {
            unique = format!("{base}-{n}");
            n += 1;
        }
        ob.tag.clone_from(&unique);
        node_tags.push(unique);
        outbounds.push(ob);
    }

    let mut selector_members = vec!["auto".to_owned()];
    selector_members.extend(node_tags.iter().cloned());

    outbounds.push(OutboundConfig {
        tag: "auto".to_owned(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::UrlTest {
            outbounds: node_tags,
            url: Some(crate::ping::DEFAULT_PING_URL.to_owned()),
            interval_secs: Some(180),
            tolerance_ms: Some(50),
        },
    });
    outbounds.push(OutboundConfig {
        tag: "proxy".to_owned(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::Selector {
            outbounds: selector_members,
            default: Some("auto".to_owned()),
        },
    });
    outbounds.push(OutboundConfig {
        tag: "direct".to_owned(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::Direct {
            bind_interface: None,
            routing_mark: None,
            domain_strategy: None,
        },
    });
    outbounds.push(OutboundConfig {
        tag: "block".to_owned(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::Block {
            mode: zurvan_config::BlockMode::Rst,
        },
    });

    Config {
        inbounds: vec![InboundConfig {
            tag: "mixed-in".to_owned(),
            listen: listen.to_owned(),
            listen_port: port,
            sniff: true,
            sniff_override_destination: false,
            sockopt: None,
            finalmask: None,
            fallbacks: Vec::new(),
            settings: InboundSettings::Mixed { users: Vec::new() },
        }],
        outbounds,
        route: RouteConfig {
            final_outbound: Some("proxy".to_owned()),
            ..RouteConfig::default()
        },
        ..Config::default()
    }
}

pub async fn fetch_and_compile_geodata(
    url: &str,
    output_zrs: &Path,
    timeout: Duration,
) -> Result<CompileSummary> {
    let bytes = fetch_url_bytes(url, timeout).await?;
    if zurvan_route::is_srs_bytes(&bytes) {
        let decoded = zurvan_route::decode_srs(&bytes)?;
        return compile_to_zrs_file(&decoded.data, output_zrs);
    }
    let text = String::from_utf8(bytes)
        .map_err(|e| ZurvanError::Protocol(format!("geodata response is not UTF-8: {e}")))?;

    let mut compiler = RuleSetCompiler::new();
    if text.trim_start().starts_with('{') {
        compiler.parse_singbox_json(&text)?;
    } else {
        compiler.parse_text_list(&text);
    }
    let data = compiler.finish();
    compile_to_zrs_file(&data, output_zrs)
}
