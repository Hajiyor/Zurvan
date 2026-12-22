use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};
use zurvan_transport::{
    WsConfig, WsStream, decode_grpc_gun_frame, encode_grpc_gun_frame,
};

#[derive(Debug, Clone, Default)]
pub enum ServerTransport {
    #[default]
    Raw,
    WebSocket {
        path: String,
    },
    HttpUpgrade {
        path: String,
    },
    Xhttp {
        path: String,
    },
    Grpc {
        service_name: String,
    },
}

struct PrefixedStream {
    prefix: BytesMut,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for PrefixedStream {}

struct H2ServerProxyStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    raw_in: BytesMut,
    read_buf: BytesMut,
    write_buf: Bytes,
    grpc_framing: bool,
}

impl AsyncRead for H2ServerProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let take = this.read_buf.len().min(buf.remaining());
                let chunk = this.read_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.grpc_framing {
                match decode_grpc_gun_frame(&mut this.raw_in) {
                    Ok(Some(payload)) => {
                        this.read_buf.extend_from_slice(&payload);
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = this.recv.flow_control().release_capacity(data.len());
                    if this.grpc_framing {
                        this.raw_in.extend_from_slice(&data);
                    } else {
                        let take = data.len().min(buf.remaining());
                        buf.put_slice(&data[..take]);
                        if take < data.len() {
                            this.read_buf.extend_from_slice(&data[take..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2ServerProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            this.send.reserve_capacity(this.write_buf.len());
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(this.write_buf.len());
                    let chunk = this.write_buf.split_to(take);
                    this.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take_in = buf.len().min(16_000);
        let mut payload = if this.grpc_framing {
            encode_grpc_gun_frame(&buf[..take_in])
        } else {
            Bytes::copy_from_slice(&buf[..take_in])
        };
        this.send.reserve_capacity(payload.len());
        match this.send.poll_capacity(cx) {
            Poll::Pending => {
                return Poll::Pending;
            }
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "H2 send stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::other(e.to_string())));
            }
            Poll::Ready(Some(Ok(cap))) => {
                let send_now = cap.min(payload.len());
                let chunk = payload.split_to(send_now);
                this.send
                    .send_data(chunk, false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if !payload.is_empty() {
                    this.write_buf = payload;
                }
                Poll::Ready(Ok(take_in))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            this.send.reserve_capacity(this.write_buf.len());
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(this.write_buf.len());
                    let chunk = this.write_buf.split_to(take);
                    this.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            match self.as_mut().poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if self.grpc_framing {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = self.send.send_trailers(trailers);
        } else {
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for H2ServerProxyStream {}

pub async fn accept_server_transport(
    stream: BoxedStream,
    transport: &ServerTransport,
) -> Result<BoxedStream> {
    accept_server_transport_with_xhttp_registry(stream, transport, None).await
}

pub async fn accept_server_transport_with_xhttp_registry(
    mut stream: BoxedStream,
    transport: &ServerTransport,
    xhttp_registry: Option<std::sync::Arc<zurvan_transport::XhttpSessionRegistry>>,
) -> Result<BoxedStream> {
    match transport {
        ServerTransport::Raw => Ok(stream),
        ServerTransport::WebSocket { path } => {
            let ws_cfg = WsConfig {
                path: path.clone(),
                ..WsConfig::default()
            };
            let ws = WsStream::accept(stream, &ws_cfg).await?;
            Ok(Box::new(ws))
        }
        ServerTransport::HttpUpgrade { path } => {
            let mut header_buf = BytesMut::with_capacity(1024);
            let mut tmp = [0_u8; 512];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.map_err(ZurvanError::Io)?;
                if n == 0 {
                    return Err(ZurvanError::Closed("HTTPUpgrade EOF before headers"));
                }
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if header_buf.len() > 8192 {
                    return Err(ZurvanError::Protocol(
                        "HTTPUpgrade headers too large".into(),
                    ));
                }
            };
            let req_head = String::from_utf8_lossy(&header_buf[..header_end]);
            let mut lines = req_head.lines();
            let first_line = lines.next().unwrap_or_default();
            let req_path = first_line
                .split_whitespace()
                .nth(1)
                .map(|target| target.split('?').next().unwrap_or(target))
                .unwrap_or_default();
            let mut has_upgrade_conn = false;
            let mut has_upgrade_ws = false;
            for line in lines {
                if let Some((name, val)) = line.split_once(':') {
                    let n = name.trim();
                    let v = val.trim();
                    if n.eq_ignore_ascii_case("connection")
                        && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                    {
                        has_upgrade_conn = true;
                    } else if n.eq_ignore_ascii_case("upgrade")
                        && v.eq_ignore_ascii_case("websocket")
                    {
                        has_upgrade_ws = true;
                    }
                }
            }
            if !has_upgrade_conn || !has_upgrade_ws {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(ZurvanError::Protocol(
                    "HTTPUpgrade missing Connection: Upgrade or Upgrade: websocket header".into(),
                ));
            }
            if !path.is_empty() && req_path != path.as_str() {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(ZurvanError::Protocol(format!(
                    "HTTPUpgrade path mismatch (got '{req_path}', expected '{path}')"
                )));
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await
                .map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            let leftover = header_buf.split_off(header_end);
            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream {
                    prefix: leftover,
                    inner: stream,
                }))
            }
        }
        ServerTransport::Xhttp { path } => {
            if let Some(reg) = xhttp_registry {
                zurvan_transport::xhttp::accept_xhttp_h2_with_registry(stream, path, reg).await
            } else {
                zurvan_transport::accept_xhttp_h2(stream, path).await
            }
        }
        ServerTransport::Grpc { service_name } => {
            let svc = service_name.trim_start_matches('/');
            let expected = format!("/{svc}/Tun");
            accept_h2_transport(stream, &expected, true).await
        }
    }
}

async fn accept_h2_transport(
    stream: BoxedStream,
    expected_path: &str,
    grpc_framing: bool,
) -> Result<BoxedStream> {
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| ZurvanError::Protocol(format!("H2 server handshake failed: {e}")))?;
    let Some(req_res) = conn.accept().await else {
        return Err(ZurvanError::Closed("H2 client closed before request"));
    };
    let (req, mut respond) =
        req_res.map_err(|e| ZurvanError::Protocol(format!("H2 server accept failed: {e}")))?;
    if !expected_path.is_empty() && !req.uri().path().starts_with(expected_path) {
        let resp = http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(())
            .map_err(|e| ZurvanError::Other(e.to_string()))?;
        let _ = respond.send_response(resp, true);
        return Err(ZurvanError::Protocol(format!(
            "H2 transport path mismatch: got '{}', expected '{expected_path}'",
            req.uri().path()
        )));
    }

    let mut resp_builder = http::Response::builder().status(http::StatusCode::OK);
    if grpc_framing {
        resp_builder = resp_builder.header("content-type", "application/grpc");
    }
    let resp = resp_builder
        .body(())
        .map_err(|e| ZurvanError::Other(e.to_string()))?;
    let send = respond
        .send_response(resp, false)
        .map_err(|e| ZurvanError::Protocol(format!("H2 send_response failed: {e}")))?;
    let recv = req.into_body();

    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
    });

    Ok(Box::new(H2ServerProxyStream {
        recv,
        send,
        raw_in: BytesMut::with_capacity(8192),
        read_buf: BytesMut::new(),
        write_buf: Bytes::new(),
        grpc_framing,
    }))
}

pub async fn accept_grpc_h2_streams<F, Fut>(
    stream: BoxedStream,
    service_name: &str,
    on_stream: F,
) -> Result<()>
where
    F: Fn(BoxedStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let svc = service_name.trim_start_matches('/');
    let expected = format!("/{svc}/Tun");
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| ZurvanError::Protocol(format!("H2 server handshake failed: {e}")))?;
    let on_stream = std::sync::Arc::new(on_stream);
    while let Some(req_res) = conn.accept().await {
        let (req, mut respond) = match req_res {
            Ok(pair) => pair,
            Err(_) => break,
        };
        if !expected.is_empty() && !req.uri().path().starts_with(&expected) {
            if let Ok(resp) = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
            {
                let _ = respond.send_response(resp, true);
            }
            continue;
        }
        let resp = match http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/grpc")
            .body(())
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        let send = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let recv = req.into_body();
        let proxy_stream: BoxedStream = Box::new(H2ServerProxyStream {
            recv,
            send,
            raw_in: BytesMut::with_capacity(8192),
            read_buf: BytesMut::new(),
            write_buf: Bytes::new(),
            grpc_framing: true,
        });
        let cb = std::sync::Arc::clone(&on_stream);
        tokio::spawn(async move {
            cb(proxy_stream).await;
        });
    }
    Ok(())
}
