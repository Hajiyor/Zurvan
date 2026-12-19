use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::SinkExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use zurvan_common::{Result, ZurvanError};

use crate::management::{ControlPlane, DynamicUser};
use crate::metrics::probe_process_resources;

#[derive(Debug)]
pub struct ApiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    cp: Arc<ControlPlane>,
}

impl ApiServer {
    pub async fn bind(addr: SocketAddr, cp: Arc<ControlPlane>) -> Result<Self> {
        let listener = TcpListener::bind(addr).await.map_err(ZurvanError::Io)?;
        let local_addr = listener.local_addr().map_err(ZurvanError::Io)?;
        Ok(Self {
            listener,
            local_addr,
            cp,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, cancel: CancellationToken) {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                res = self.listener.accept() => {
                    let Ok((stream, _peer)) = res else { break };
                    let cp = Arc::clone(&self.cp);
                    let child_cancel = cancel.child_token();
                    tokio::spawn(async move {
                        if let Err(err) = handle_connection(stream, cp, child_cancel).await {
                            debug!(error = %err, "API client connection closed");
                        }
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_connection(
    mut stream: TcpStream,
    cp: Arc<ControlPlane>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut peek_buf = vec![0_u8; 4096];
    let n = stream.peek(&mut peek_buf).await.map_err(ZurvanError::Io)?;
    if n == 0 {
        return Ok(());
    }
    let head = String::from_utf8_lossy(&peek_buf[..n]);
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path_and_query = parts.next().unwrap_or("/");

    let is_ws = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("upgrade: websocket"));
    if is_ws {
        return handle_websocket(stream, path_and_query, cp, cancel).await;
    }

    let mut req_buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 8192];
    let header_end = loop {
        let read_n = stream.read(&mut chunk).await.map_err(ZurvanError::Io)?;
        if read_n == 0 {
            break None;
        }
        req_buf.extend_from_slice(&chunk[..read_n]);
        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos);
        }
        if req_buf.len() > 64 * 1024 {
            return write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "application/json",
                r#"{"error":"headers too large"}"#,
            )
            .await;
        }
    };
    let Some(hdr_pos) = header_end else {
        return Ok(());
    };
    let header_str = String::from_utf8_lossy(&req_buf[..hdr_pos]).into_owned();
    let content_length: usize = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_length > 4 * 1024 * 1024 {
        return write_http_response(
            &mut stream,
            "413 Payload Too Large",
            "application/json",
            r#"{"error":"payload too large"}"#,
        )
        .await;
    }
    let total_needed = hdr_pos + 4 + content_length;
    while req_buf.len() < total_needed {
        let read_n = stream.read(&mut chunk).await.map_err(ZurvanError::Io)?;
        if read_n == 0 {
            break;
        }
        req_buf.extend_from_slice(&chunk[..read_n]);
    }

    let auth_header = header_str.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.eq_ignore_ascii_case("authorization") {
            let trimmed = v.trim();
            Some(trimmed.strip_prefix("Bearer ").unwrap_or(trimmed))
        } else {
            None
        }
    });

    let body_bytes = req_buf.get(hdr_pos + 4..).unwrap_or(&[]);
    let body_owned = String::from_utf8_lossy(body_bytes).into_owned();
    let body = body_owned.trim();

    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let reset_flag = query
        .split('&')
        .any(|kv| kv == "reset=true" || kv == "reset=1");

    if path != "/health" && !cp.authorize(auth_header) {
        return write_http_response(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            r#"{"error":"unauthorized"}"#,
        )
        .await;
    }

    let (status, content_type, resp_body) = match (method, path) {
        ("GET", "/health") => (
            "200 OK",
            "application/json",
            serde_json::to_string(&cp.health()).unwrap_or_else(|_| "{}".to_owned()),
        ),
        ("GET", "/version") => (
            "200 OK",
            "application/json",
            json!({ "version": env!("CARGO_PKG_VERSION"), "meta": true }).to_string(),
        ),
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4",
            cp.metrics().render_prometheus(cp.tracker()),
        ),
        ("GET", "/memory") => {
            let (rss, fds) = probe_process_resources();
            (
                "200 OK",
                "application/json",
                json!({ "inuse": rss, "open_fds": fds }).to_string(),
            )
        }
        ("GET", "/traffic") => {
            let snap = cp.tracker().snapshot();
            (
                "200 OK",
                "application/json",
                json!({ "up": snap.total_bytes_up, "down": snap.total_bytes_down }).to_string(),
            )
        }
        ("GET", "/connections") => {
            let snap = cp.tracker().snapshot();
            let sessions: Vec<_> = cp
                .tracker()
                .list_sessions()
                .into_iter()
                .map(|s| {
                    json!({
                        "id": s.meta.id.as_u64(),
                        "inbound": s.meta.inbound_tag.as_ref(),
                        "user": s.meta.user_id.as_deref(),
                        "source": s.meta.source.ip().to_string(),
                        "destination": s.meta.destination.to_string(),
                        "upload": s.traffic.bytes_up,
                        "download": s.traffic.bytes_down,
                    })
                })
                .collect();
            (
                "200 OK",
                "application/json",
                json!({
                    "downloadTotal": snap.total_bytes_down,
                    "uploadTotal": snap.total_bytes_up,
                    "connections": sessions,
                })
                .to_string(),
            )
        }
        ("GET", "/proxies") => {
            let proxies: serde_json::Map<String, serde_json::Value> = cp
                .list_selectors()
                .into_iter()
                .map(|(k, now)| (k, json!({ "type": "Selector", "now": now })))
                .collect();
            (
                "200 OK",
                "application/json",
                json!({ "proxies": proxies }).to_string(),
            )
        }
        ("GET", "/api/v1/users") => (
            "200 OK",
            "application/json",
            serde_json::to_string(&cp.list_users()).unwrap_or_else(|_| "[]".to_owned()),
        ),
        ("POST", "/api/v1/users") => match serde_json::from_str::<DynamicUser>(body) {
            Ok(user) => {
                cp.add_user(user);
                ("200 OK", "application/json", r#"{"ok":true}"#.to_owned())
            }
            Err(err) => (
                "400 Bad Request",
                "application/json",
                json!({ "error": err.to_string() }).to_string(),
            ),
        },
        ("GET", "/api/v1/stats/users") => (
            "200 OK",
            "application/json",
            serde_json::to_string(&cp.query_user_stats(reset_flag))
                .unwrap_or_else(|_| "[]".to_owned()),
        ),
        ("GET", "/api/v1/stats/inbounds") => (
            "200 OK",
            "application/json",
            serde_json::to_string(&cp.query_inbound_stats(reset_flag))
                .unwrap_or_else(|_| "[]".to_owned()),
        ),
        ("POST", "/api/v1/reload") => {
            match zurvan_config::load_from_str(body, Some(zurvan_config::ConfigFormat::Toml)) {
                Ok(cfg) => match cp.trigger_reload(cfg).await {
                    Ok(()) => (
                        "200 OK",
                        "application/json",
                        json!({ "ok": true, "generation": cp.health().generation }).to_string(),
                    ),
                    Err(err) => (
                        "500 Internal Server Error",
                        "application/json",
                        json!({ "error": err.to_string() }).to_string(),
                    ),
                },
                Err(err) => (
                    "400 Bad Request",
                    "application/json",
                    json!({ "error": err.to_string() }).to_string(),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/users/") => {
            let id = &p["/api/v1/users/".len()..];
            let removed = cp.remove_user(id);
            (
                "200 OK",
                "application/json",
                json!({ "removed": removed }).to_string(),
            )
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id_str = &p["/connections/".len()..];
            let killed = id_str.parse::<u64>().is_ok_and(|id| cp.kill_session(id));
            (
                "200 OK",
                "application/json",
                json!({ "killed": killed }).to_string(),
            )
        }
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let name = p.trim_start_matches("/proxies/").trim_end_matches("/delay");
            let url = query_param(query, "url")
                .unwrap_or_else(|| zurvan_core::DEFAULT_PING_URL.to_owned());
            let timeout_ms = query_param(query, "timeout")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5000);
            if let Some(engine) = cp.engine() {
                let snap = engine.snapshot();
                if let Some(ob) = snap.outbounds.get(name) {
                    let res = zurvan_core::real_delay_ping(
                        ob.as_ref(),
                        &url,
                        Duration::from_millis(timeout_ms),
                    )
                    .await;
                    if let Some(delay) = res.rtt_ms {
                        (
                            "200 OK",
                            "application/json",
                            json!({ "delay": delay, "status": res.status_code }).to_string(),
                        )
                    } else {
                        (
                            "504 Gateway Timeout",
                            "application/json",
                            json!({ "message": res.error.unwrap_or_else(|| "timeout".to_owned()) })
                                .to_string(),
                        )
                    }
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        json!({ "message": format!("proxy '{name}' not found") }).to_string(),
                    )
                }
            } else {
                (
                    "503 Service Unavailable",
                    "application/json",
                    r#"{"message":"engine not attached"}"#.to_owned(),
                )
            }
        }
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/tcping") => {
            let name = p
                .trim_start_matches("/proxies/")
                .trim_end_matches("/tcping");
            let timeout_ms = query_param(query, "timeout")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5000);
            let count = query_param(query, "count")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(1);
            if let Some(engine) = cp.engine() {
                let snap = engine.snapshot();
                let ep = snap
                    .config
                    .outbounds
                    .iter()
                    .find(|o| o.tag == name)
                    .and_then(zurvan_core::extract_outbound_endpoint);
                if let Some((server, port)) = ep {
                    let res = zurvan_core::tcp_ping(
                        name,
                        server,
                        port,
                        Duration::from_millis(timeout_ms),
                        count,
                    )
                    .await;
                    let status = if res.avg_ms.is_some() {
                        "200 OK"
                    } else {
                        "504 Gateway Timeout"
                    };
                    (
                        status,
                        "application/json",
                        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned()),
                    )
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        json!({ "message": format!("remote proxy '{name}' not found") })
                            .to_string(),
                    )
                }
            } else {
                (
                    "503 Service Unavailable",
                    "application/json",
                    r#"{"message":"engine not attached"}"#.to_owned(),
                )
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let group = &p["/proxies/".len()..];
            let target = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("name")?.as_str().map(str::to_owned));
            match target {
                Some(name) => match cp.switch_selector(group, &name) {
                    Ok(()) => ("204 No Content", "application/json", String::new()),
                    Err(err) => (
                        "404 Not Found",
                        "application/json",
                        json!({ "error": err.to_string() }).to_string(),
                    ),
                },
                None => (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing name"}"#.to_owned(),
                ),
            }
        }
        _ => (
            "404 Not Found",
            "application/json",
            r#"{"error":"not found"}"#.to_owned(),
        ),
    };

    write_http_response(&mut stream, status, content_type, &resp_body).await
}

async fn handle_websocket(
    stream: TcpStream,
    path: &str,
    cp: Arc<ControlPlane>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut ws = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|e| ZurvanError::Protocol(format!("API websocket handshake failed: {e}")))?;

    let mut ticker = tokio::time::interval(Duration::from_millis(50));
    for _ in 0..3 {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = ticker.tick() => {
                let snap = cp.tracker().snapshot();
                let payload = if path.starts_with("/ws/connections") {
                    json!({ "active": snap.active_connections, "total": snap.total_connections }).to_string()
                } else {
                    json!({ "up": snap.total_bytes_up, "down": snap.total_bytes_down }).to_string()
                };
                if ws.send(Message::Text(payload.into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = ws.close(None).await;
    Ok(())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(percent_decode_simple(v))
        } else {
            None
        }
    })
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .map_err(ZurvanError::Io)?;
    if !body.is_empty() {
        stream
            .write_all(body.as_bytes())
            .await
            .map_err(ZurvanError::Io)?;
    }
    stream.flush().await.map_err(ZurvanError::Io)?;
    Ok(())
}
