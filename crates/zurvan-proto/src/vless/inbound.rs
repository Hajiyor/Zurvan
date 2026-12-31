use std::net::SocketAddr;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::debug;
use zurvan_common::{BoxFuture, BoxedStream, Inbound, Network, Result, SessionMeta, ZurvanError};
use zurvan_net::{TcpListenerFactory, TcpListenerOptions};
use zurvan_tls::{RealityAcceptOutcome, RealityServer, TlsServer};

use crate::inbound::SessionHandler;
use crate::server_transport::{
    ServerTransport, accept_grpc_h2_streams, accept_server_transport_with_xhttp_registry,
};
use crate::vless::codec::{
    VlessCommand, VlessResponse, VlessUserTable, read_vless_request, write_vless_response,
};
use crate::vless::vision::{VisionStream, validate_vision_transport};
use crate::vless::xray_enc::{XrayVlessDecConfig, XrayVlessEncStream};

pub enum VlessServerSecurity {
    None,
    Tls(Arc<TlsServer>),
    Reality(Arc<RealityServer>),
}

impl std::fmt::Debug for VlessServerSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Tls(_) => f.write_str("Tls"),
            Self::Reality(_) => f.write_str("Reality"),
        }
    }
}

pub struct VlessInbound {
    tag: String,
    listen: SocketAddr,
    users: Arc<VlessUserTable>,
    security: Arc<VlessServerSecurity>,
    transport: ServerTransport,
    decryption: Option<Arc<XrayVlessDecConfig>>,
    finalmask_steps: Vec<zurvan_transport::TcpFinalmaskStep>,
    handler: Arc<dyn SessionHandler>,
    listener_options: TcpListenerOptions,
}

impl std::fmt::Debug for VlessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessInbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}

impl VlessInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        users: VlessUserTable,
        security: VlessServerSecurity,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            users: Arc::new(users),
            security: Arc::new(security),
            transport: ServerTransport::Raw,
            decryption: None,
            finalmask_steps: Vec::new(),
            handler,
            listener_options: TcpListenerOptions::default(),
        }
    }

    #[must_use]
    pub fn with_transport(mut self, transport: ServerTransport) -> Self {
        self.transport = transport;
        self
    }

    #[must_use]
    pub fn with_decryption(mut self, decryption: Option<XrayVlessDecConfig>) -> Self {
        self.decryption = decryption.map(Arc::new);
        self
    }

    #[must_use]
    pub fn with_finalmask(mut self, steps: Vec<zurvan_transport::TcpFinalmaskStep>) -> Self {
        self.finalmask_steps = steps;
        self
    }

    #[must_use]
    pub fn with_listener_options(mut self, options: TcpListenerOptions) -> Self {
        self.listener_options = options;
        self
    }

    pub fn users_handle(&self) -> Arc<VlessUserTable> {
        Arc::clone(&self.users)
    }
}

impl Inbound for VlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                TcpListenerFactory::new(self.listener_options.clone()).bind_tokio(self.listen)?;
            let xhttp_registry = zurvan_transport::XhttpSessionRegistry::new(
                zurvan_transport::XhttpConfig::default(),
            );

            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (tcp, peer) = res?;
                        let _ = tcp.set_nodelay(true);
                        let tag = self.tag.clone();
                        let users = Arc::clone(&self.users);
                        let security = Arc::clone(&self.security);
                        let transport = self.transport.clone();
                        let decryption = self.decryption.clone();
                        let finalmask_steps = self.finalmask_steps.clone();
                        let handler = Arc::clone(&self.handler);
                        let xhttp_reg = Arc::clone(&xhttp_registry);
                        let conn_cancel = cancel.child_token();

                        tokio::spawn(async move {
                            if let Err(err) = serve_vless_connection(
                                tag,
                                peer,
                                tcp,
                                users,
                                security,
                                transport,
                                decryption,
                                finalmask_steps,
                                xhttp_reg,
                                handler,
                                conn_cancel,
                            )
                            .await
                            {
                                debug!(peer = %peer, error = %err, "VLESS inbound session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_vless_connection(
    tag: String,
    peer: SocketAddr,
    tcp: tokio::net::TcpStream,
    users: Arc<VlessUserTable>,
    security: Arc<VlessServerSecurity>,
    transport: ServerTransport,
    decryption: Option<Arc<XrayVlessDecConfig>>,
    finalmask_steps: Vec<zurvan_transport::TcpFinalmaskStep>,
    xhttp_registry: Arc<zurvan_transport::XhttpSessionRegistry>,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let raw_stream: BoxedStream = if finalmask_steps.is_empty() {
        Box::new(tcp)
    } else {
        zurvan_transport::wrap_tcp_finalmask(Box::new(tcp), &finalmask_steps)
    };
    let tls_or_reality = !matches!(security.as_ref(), VlessServerSecurity::None);
    let transport_name = match &transport {
        ServerTransport::Raw => "tcp",
        ServerTransport::WebSocket { .. } => "ws",
        ServerTransport::HttpUpgrade { .. } => "httpupgrade",
        ServerTransport::Xhttp { .. } => "xhttp",
        ServerTransport::Grpc { .. } => "grpc",
    };
    let mut stream: BoxedStream = match security.as_ref() {
        VlessServerSecurity::None => raw_stream,
        VlessServerSecurity::Tls(tls) => Box::new(tls.accept(raw_stream).await?),
        VlessServerSecurity::Reality(reality) => {
            match reality
                .handle_connection(raw_stream, cancel.clone())
                .await?
            {
                RealityAcceptOutcome::Authorized(s) => s,
                RealityAcceptOutcome::FallbackCompleted { .. } => return Ok(()),
            }
        }
    };
    if let ServerTransport::Grpc { ref service_name } = transport {
        let svc = service_name.clone();
        return accept_grpc_h2_streams(stream, &svc, move |sub_stream| {
            let tag = tag.clone();
            let users = Arc::clone(&users);
            let decryption = decryption.clone();
            let handler = Arc::clone(&handler);
            let cancel = cancel.child_token();
            async move {
                if let Err(err) = serve_vless_stream(
                    tag,
                    peer,
                    sub_stream,
                    users,
                    decryption,
                    "grpc",
                    tls_or_reality,
                    handler,
                    cancel,
                )
                .await
                {
                    debug!(peer = %peer, error = %err, "VLESS gRPC stream ended");
                }
            }
        })
        .await;
    }

    stream = accept_server_transport_with_xhttp_registry(stream, &transport, Some(xhttp_registry))
        .await?;
    serve_vless_stream(
        tag,
        peer,
        stream,
        users,
        decryption,
        transport_name,
        tls_or_reality,
        handler,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_vless_stream(
    tag: String,
    peer: SocketAddr,
    mut stream: BoxedStream,
    users: Arc<VlessUserTable>,
    decryption: Option<Arc<XrayVlessDecConfig>>,
    transport_name: &str,
    tls_or_reality: bool,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    if let Some(dec_cfg) = decryption {
        stream = Box::new(XrayVlessEncStream::accept(stream, &dec_cfg).await?);
    }

    let req = read_vless_request(&mut stream).await?;
    let user_entry = users
        .get(&req.uuid)
        .ok_or_else(|| ZurvanError::Protocol("unauthorized VLESS UUID".to_owned()))?;
    let user_id = Arc::clone(&user_entry.name);
    let user_flow = user_entry.flow.clone();
    match req.command {
        VlessCommand::Tcp => {
            let dest = req.destination.ok_or_else(|| {
                ZurvanError::InvalidAddress("VLESS request missing destination".to_owned())
            })?;
            let req_is_vision = matches!(
                req.addons.flow.as_str(),
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            );
            let use_vision = if req_is_vision {
                if let Some(ref allowed_flow) = user_flow
                    && !allowed_flow.is_empty()
                    && allowed_flow != &req.addons.flow
                {
                    return Err(ZurvanError::Protocol(format!(
                        "VLESS flow mismatch: client requested '{}', user configured '{}'",
                        req.addons.flow, allowed_flow
                    )));
                }
                validate_vision_transport(&req.addons.flow, transport_name, tls_or_reality)?;
                true
            } else {
                false
            };
            write_vless_response(&mut stream, &VlessResponse::default()).await?;
            let final_stream: BoxedStream = if use_vision {
                Box::new(VisionStream::new(stream, req.uuid))
            } else {
                stream
            };
            let meta = SessionMeta::new(Network::Tcp, peer, dest, tag).with_user(user_id);
            handler.handle_tcp(meta, final_stream, cancel).await
        }
        VlessCommand::Udp => {
            let dest = req.destination.ok_or_else(|| {
                ZurvanError::InvalidAddress("VLESS UDP request missing destination".to_owned())
            })?;
            write_vless_response(&mut stream, &VlessResponse::default()).await?;
            let meta = SessionMeta::new(Network::Udp, peer, dest.clone(), tag).with_user(user_id);
            let pkt = Box::new(VlessUdpInboundConn::new(stream, dest, peer));
            handler.handle_udp(meta, pkt, cancel).await
        }
        VlessCommand::Mux => {
            write_vless_response(&mut stream, &VlessResponse::default()).await?;
            let dest = req.destination.unwrap_or_else(|| {
                zurvan_common::Address::from_socket_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
            });
            let meta = SessionMeta::new(Network::Udp, peer, dest, tag).with_user(user_id);
            let pkt = Box::new(VlessXudpInboundConn::new(stream, peer));
            handler.handle_udp(meta, pkt, cancel).await
        }
    }
}

struct VlessUdpInboundConn {
    stream: tokio::sync::Mutex<BoxedStream>,
    destination: zurvan_common::Address,
    local_addr: SocketAddr,
}

impl std::fmt::Debug for VlessUdpInboundConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessUdpInboundConn")
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl VlessUdpInboundConn {
    fn new(
        stream: BoxedStream,
        destination: zurvan_common::Address,
        local_addr: SocketAddr,
    ) -> Self {
        Self {
            stream: tokio::sync::Mutex::new(stream),
            destination,
            local_addr,
        }
    }
}

impl zurvan_common::PacketConn for VlessUdpInboundConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            let mut stream = self.stream.lock().await;
            let len = usize::from(stream.read_u16().await.map_err(ZurvanError::Io)?);
            let mut payload = vec![0_u8; len];
            if len > 0 {
                stream
                    .read_exact(&mut payload)
                    .await
                    .map_err(ZurvanError::Io)?;
            }
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, self.destination.clone()))
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        _target: &'a zurvan_common::Address,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let len = u16::try_from(buf.len())
                .map_err(|_| ZurvanError::Protocol("VLESS UDP packet exceeds u16".into()))?;
            let mut stream = self.stream.lock().await;
            stream
                .write_all(&len.to_be_bytes())
                .await
                .map_err(ZurvanError::Io)?;
            stream.write_all(buf).await.map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let mut stream = self.stream.lock().await;
            let _ = stream.shutdown().await;
            Ok(())
        })
    }
}

struct VlessXudpInboundConn {
    stream: tokio::sync::Mutex<BoxedStream>,
    local_addr: SocketAddr,
    last_session_id: std::sync::atomic::AtomicU16,
}

impl std::fmt::Debug for VlessXudpInboundConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessXudpInboundConn")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl VlessXudpInboundConn {
    fn new(stream: BoxedStream, local_addr: SocketAddr) -> Self {
        Self {
            stream: tokio::sync::Mutex::new(stream),
            local_addr,
            last_session_id: std::sync::atomic::AtomicU16::new(1),
        }
    }
}

impl zurvan_common::PacketConn for VlessXudpInboundConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            let mut stream = self.stream.lock().await;
            loop {
                let mut meta_len_buf = [0_u8; 2];
                stream
                    .read_exact(&mut meta_len_buf)
                    .await
                    .map_err(ZurvanError::Io)?;
                let meta_len = usize::from(u16::from_be_bytes(meta_len_buf));
                let mut raw = vec![0_u8; 2 + meta_len];
                raw[..2].copy_from_slice(&meta_len_buf);
                if meta_len > 0 {
                    stream
                        .read_exact(&mut raw[2..])
                        .await
                        .map_err(ZurvanError::Io)?;
                }
                if raw.len() >= 6 && (raw[5] & 0x01) != 0 {
                    let mut plen_buf = [0_u8; 2];
                    stream
                        .read_exact(&mut plen_buf)
                        .await
                        .map_err(ZurvanError::Io)?;
                    let plen = usize::from(u16::from_be_bytes(plen_buf));
                    raw.extend_from_slice(&plen_buf);
                    let start = raw.len();
                    raw.resize(start + plen, 0);
                    if plen > 0 {
                        stream
                            .read_exact(&mut raw[start..])
                            .await
                            .map_err(ZurvanError::Io)?;
                    }
                }
                let (frame, _) = crate::vless::xudp::decode_xudp_frame(&raw)?;
                if (frame.option & 0x02) != 0 {
                    return Err(ZurvanError::Protocol(format!(
                        "XUDP session {} signaled error option",
                        frame.session_id
                    )));
                }
                match frame.status {
                    crate::vless::xudp::XudpStatus::End => {
                        return Err(ZurvanError::Closed("XUDP session closed by peer"));
                    }
                    crate::vless::xudp::XudpStatus::KeepAlive => {
                        continue;
                    }
                    crate::vless::xudp::XudpStatus::New | crate::vless::xudp::XudpStatus::Keep => {}
                }
                self.last_session_id
                    .store(frame.session_id, std::sync::atomic::Ordering::Relaxed);
                let target = frame.destination.unwrap_or_else(|| {
                    zurvan_common::Address::from_socket_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
                });
                let n = frame.payload.len().min(buf.len());
                buf[..n].copy_from_slice(&frame.payload[..n]);
                return Ok((n, target));
            }
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a zurvan_common::Address,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let frame = crate::vless::xudp::XudpFrame {
                session_id: self
                    .last_session_id
                    .load(std::sync::atomic::Ordering::Relaxed),
                status: crate::vless::xudp::XudpStatus::Keep,
                option: 0x01,
                destination: Some(target.clone()),
                global_id: None,
                payload: buf.to_vec(),
            };
            let wire = crate::vless::xudp::encode_xudp_frame(&frame)?;
            let mut stream = self.stream.lock().await;
            stream.write_all(&wire).await.map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let mut stream = self.stream.lock().await;
            let _ = stream.shutdown().await;
            Ok(())
        })
    }
}
