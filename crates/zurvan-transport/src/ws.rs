use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use futures_util::{Sink, Stream};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    Request as WsServerRequest, Response as WsServerResponse,
};
use zurvan_common::{ProxyStream, Result, ZurvanError};

#[derive(Debug, Clone)]
pub struct WsConfig {
    pub path: String,
    pub host: String,
    pub early_data_header: String,
    pub max_early_data: usize,
    pub extra_headers: Vec<(String, String)>,
    pub use_tls: bool,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            path: "/".to_owned(),
            host: "localhost".to_owned(),
            early_data_header: "Sec-WebSocket-Protocol".to_owned(),
            max_early_data: 2048,
            extra_headers: Vec::new(),
            use_tls: false,
        }
    }
}

#[derive(Debug)]
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    early_data: Bytes,
    read_buf: Bytes,
}

impl<S: ProxyStream> WsStream<S> {
    pub async fn connect(stream: S, config: &WsConfig, early_data: &[u8]) -> Result<Self> {
        let scheme = if config.use_tls { "wss" } else { "ws" };
        Self::connect_with_scheme(stream, config, early_data, scheme).await
    }

    pub async fn connect_wss(stream: S, config: &WsConfig, early_data: &[u8]) -> Result<Self> {
        Self::connect_with_scheme(stream, config, early_data, "wss").await
    }

    pub async fn connect_with_scheme(
        stream: S,
        config: &WsConfig,
        early_data: &[u8],
        scheme: &str,
    ) -> Result<Self> {
        if scheme != "ws" && scheme != "wss" {
            return Err(ZurvanError::Protocol(format!(
                "invalid WebSocket scheme '{scheme}'"
            )));
        }
        let uri = format!("{scheme}://{}{}", config.host, config.path);
        let mut builder = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("Host", &config.host)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header(
                "Sec-WebSocket-Key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            );

        if !early_data.is_empty() && config.max_early_data > 0 {
            let take = early_data.len().min(config.max_early_data);
            let encoded = URL_SAFE_NO_PAD.encode(&early_data[..take]);
            builder = builder.header(&config.early_data_header, encoded);
        }
        for (k, v) in &config.extra_headers {
            builder = builder.header(k.as_str(), v.as_str());
        }

        let req = builder
            .body(())
            .map_err(|err| ZurvanError::Protocol(format!("WS request build failed: {err}")))?;

        let (ws, _resp) = tokio_tungstenite::client_async(req, stream)
            .await
            .map_err(|err| ZurvanError::Protocol(format!("WS client handshake failed: {err}")))?;

        Ok(Self {
            inner: ws,
            early_data: Bytes::new(),
            read_buf: Bytes::new(),
        })
    }

    pub async fn accept(stream: S, config: &WsConfig) -> Result<Self> {
        let mut extracted_early = Bytes::new();
        let header_name = config.early_data_header.clone();
        let max_ed = config.max_early_data;

        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            |req: &WsServerRequest, mut resp: WsServerResponse| {
                if max_ed > 0
                    && let Some(val) = req.headers().get(&header_name)
                    && let Ok(s) = val.to_str()
                    && let Ok(decoded) = URL_SAFE_NO_PAD.decode(s.trim())
                    && decoded.len() <= max_ed
                {
                    extracted_early = Bytes::from(decoded);
                    if header_name.eq_ignore_ascii_case("sec-websocket-protocol") {
                        resp.headers_mut()
                            .insert("sec-websocket-protocol", val.clone());
                    }
                }
                Ok(resp)
            },
        )
        .await
        .map_err(|err| ZurvanError::Protocol(format!("WS server handshake failed: {err}")))?;

        Ok(Self {
            inner: ws,
            early_data: extracted_early,
            read_buf: Bytes::new(),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.early_data.is_empty() {
            let n = this.early_data.len().min(buf.remaining());
            buf.put_slice(&this.early_data.split_to(n));
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.read_buf.is_empty() {
                let n = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => this.read_buf = data,
                    Message::Text(text) => this.read_buf = Bytes::from(text.as_bytes().to_vec()),
                    Message::Close(_) => return Poll::Ready(Ok(())),
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err.to_string()))),
            Poll::Ready(Ok(())) => {}
        }
        let msg = Message::Binary(Bytes::copy_from_slice(buf));
        Pin::new(&mut this.inner)
            .start_send(msg)
            .map_err(|err| io::Error::other(err.to_string()))?;
        if let Poll::Ready(Err(err)) = Pin::new(&mut this.inner).poll_flush(cx) {
            return Poll::Ready(Err(io::Error::other(err.to_string())));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_flush(cx)
            .map_err(|err| io::Error::other(err.to_string()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_close(cx)
            .map_err(|err| io::Error::other(err.to_string()))
    }
}

impl<S: ProxyStream> ProxyStream for WsStream<S> {}
