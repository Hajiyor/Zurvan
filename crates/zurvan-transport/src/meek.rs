use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
    DuplexStream, ReadBuf,
};
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};

const MAX_MEEK_CONTENT_LENGTH: usize = 4 * 1024 * 1024;
const MAX_MEEK_HEADER_BYTES: usize = 8192;
const MEEK_POLL_MIN: Duration = Duration::from_millis(50);
const MEEK_POLL_MAX: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct MeekConfig {
    pub url: String,
    pub host: String,
    pub path: String,
    pub max_payload_bytes: usize,
}

impl Default for MeekConfig {
    fn default() -> Self {
        Self {
            url: "https://example.com/".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            max_payload_bytes: 65536,
        }
    }
}

pub fn build_meek_post_request(host: &str, path: &str, session_id: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Session-Id: {session_id}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn parse_meek_http_response(raw: &[u8]) -> Result<Vec<u8>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ZurvanError::Protocol("malformed meek HTTP response".into()))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    if !head.contains(" 200 ") {
        let first = head.lines().next().unwrap_or("unknown");
        return Err(ZurvanError::Protocol(format!(
            "meek HTTP rejected: {first}"
        )));
    }
    Ok(raw[sep + 4..].to_vec())
}

#[derive(Debug)]
pub struct MeekStream {
    inner: DuplexStream,
    cancel: CancellationToken,
}

impl Drop for MeekStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for MeekStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MeekStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for MeekStream {}

async fn read_http_message<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> Result<(String, Vec<u8>)> {
    let mut head = String::with_capacity(256);
    loop {
        let n = reader.read_line(&mut head).await?;
        if n == 0 {
            return Err(ZurvanError::Closed("meek HTTP EOF"));
        }
        if head.len() > MAX_MEEK_HEADER_BYTES {
            return Err(ZurvanError::Protocol("meek HTTP header too large".into()));
        }
        if head.ends_with("\r\n\r\n") || head.ends_with("\n\n") {
            break;
        }
    }
    let content_len = match head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim())
    }) {
        Some(val) => val
            .parse::<usize>()
            .map_err(|_| ZurvanError::Protocol("invalid meek Content-Length header".into()))?,
        None => 0,
    };
    if content_len > MAX_MEEK_CONTENT_LENGTH {
        return Err(ZurvanError::Protocol(format!(
            "meek Content-Length {content_len} exceeds 4 MiB limit"
        )));
    }
    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }
    Ok((head, body))
}

fn validate_meek_request_head(head: &str) -> bool {
    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        return false;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(path), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !method.eq_ignore_ascii_case("POST") || !path.starts_with('/') {
        return false;
    }
    if path.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return false;
    }
    lines.any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("x-session-id") && !v.trim().is_empty()
        })
    })
}

pub fn wrap_meek_client(transport: BoxedStream, config: MeekConfig) -> BoxedStream {
    let (app_end, mut bridge_end) = tokio::io::duplex(128 * 1024);
    let cancel = CancellationToken::new();
    let tok = cancel.clone();
    let session_id = format!("{:016x}", rand::random::<u64>());
    let max_chunk = config.max_payload_bytes.clamp(1024, 65536);

    tokio::spawn(async move {
        let mut reader = BufReader::with_capacity(16 * 1024, transport);
        let mut buf = vec![0_u8; max_chunk];
        let mut poll_delay = MEEK_POLL_MIN;
        loop {
            let sleep = tokio::time::sleep(poll_delay);
            let to_send = tokio::select! {
                biased;
                () = tok.cancelled() => break,
                res = bridge_end.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        poll_delay = MEEK_POLL_MIN;
                        buf[..n].to_vec()
                    }
                },
                () = sleep => Vec::new(),
            };
            let had_uplink = !to_send.is_empty();
            let req = build_meek_post_request(&config.host, &config.path, &session_id, &to_send);
            let inner = reader.get_mut();
            if inner.write_all(&req).await.is_err() || inner.flush().await.is_err() {
                break;
            }
            let Ok((head, body)) = read_http_message(&mut reader).await else {
                break;
            };
            if !head.contains(" 200 ") {
                break;
            }
            if !body.is_empty() {
                poll_delay = MEEK_POLL_MIN;
                if bridge_end.write_all(&body).await.is_err() {
                    break;
                }
            } else if !had_uplink {
                poll_delay = (poll_delay * 2).min(MEEK_POLL_MAX);
            }
        }
    });

    Box::new(MeekStream {
        inner: app_end,
        cancel,
    })
}

pub fn wrap_meek_server(transport: BoxedStream) -> BoxedStream {
    let (app_end, mut bridge_end) = tokio::io::duplex(128 * 1024);
    let cancel = CancellationToken::new();
    let tok = cancel.clone();

    tokio::spawn(async move {
        let mut reader = BufReader::with_capacity(16 * 1024, transport);
        let mut resp_buf = vec![0_u8; 65536];
        loop {
            let (head, req_body) = tokio::select! {
                biased;
                () = tok.cancelled() => break,
                res = read_http_message(&mut reader) => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            if !validate_meek_request_head(&head) {
                let inner = reader.get_mut();
                let _ = inner
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = inner.flush().await;
                break;
            }
            if !req_body.is_empty() && bridge_end.write_all(&req_body).await.is_err() {
                break;
            }
            let reply = match tokio::time::timeout(
                Duration::from_millis(50),
                bridge_end.read(&mut resp_buf),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => &resp_buf[..n],
                _ => &[],
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                reply.len()
            );
            let inner = reader.get_mut();
            if inner.write_all(hdr.as_bytes()).await.is_err() {
                break;
            }
            if !reply.is_empty() && inner.write_all(reply).await.is_err() {
                break;
            }
            if inner.flush().await.is_err() {
                break;
            }
        }
    });

    Box::new(MeekStream {
        inner: app_end,
        cancel,
    })
}
