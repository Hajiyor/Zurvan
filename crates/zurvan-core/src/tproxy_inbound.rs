use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, Inbound, Network, PacketConn, Result, SessionMeta, ZurvanError,
};
use zurvan_net::{
    TcpListenerFactory, TcpListenerOptions, TproxyConfig, TproxyGuard, UdpSocketFactory,
    UdpSocketOptions, enable_udp_recv_origdstaddr, get_original_dst, recv_tproxy_udp,
};
use zurvan_proto::SessionHandler;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentMode {
    Tproxy { enable_tcp: bool, enable_udp: bool },

    Redirect,
}

pub struct TproxyInbound {
    tag: String,
    bind_addr: SocketAddr,
    mode: TransparentMode,
    auto_nftables: bool,
    tproxy_cfg: TproxyConfig,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TproxyInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TproxyInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("mode", &self.mode)
            .field("auto_nftables", &self.auto_nftables)
            .finish_non_exhaustive()
    }
}

impl TproxyInbound {
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        mode: TransparentMode,
        auto_nftables: bool,
        extra_bypass_cidrs: Vec<String>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let (enable_tcp, enable_udp) = match mode {
            TransparentMode::Tproxy {
                enable_tcp,
                enable_udp,
            } => (enable_tcp, enable_udp),
            TransparentMode::Redirect => (true, false),
        };
        let mut tproxy_cfg = TproxyConfig {
            tproxy_port: bind_addr.port(),
            enable_tcp,
            enable_udp,
            ..TproxyConfig::default()
        };
        for cidr in extra_bypass_cidrs {
            if !tproxy_cfg.bypass_cidrs.contains(&cidr) {
                tproxy_cfg.bypass_cidrs.push(cidr);
            }
        }
        Self {
            tag,
            bind_addr,
            mode,
            auto_nftables,
            tproxy_cfg,
            handler,
        }
    }
}

struct TproxyUdpPacketConn {
    src: SocketAddr,
    orig_dst: SocketAddr,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    reply_socket: Mutex<Option<Arc<tokio::net::UdpSocket>>>,
    sessions: Arc<DashMap<(SocketAddr, SocketAddr), mpsc::Sender<Bytes>>>,
}

impl Drop for TproxyUdpPacketConn {
    fn drop(&mut self) {
        self.sessions.remove(&(self.src, self.orig_dst));
    }
}

impl PacketConn for TproxyUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let Ok(Some(pkt)) =
                tokio::time::timeout(std::time::Duration::from_secs(60), rx.recv()).await
            else {
                return Err(ZurvanError::Closed("TPROXY UDP session closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, Address::from_socket_addr(self.orig_dst)))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let reply_sock = {
                let mut guard = self.reply_socket.lock().await;
                if let Some(existing) = guard.as_ref() {
                    Arc::clone(existing)
                } else {
                    let opts = UdpSocketOptions {
                        reuse_addr: true,
                        transparent: true,
                        fwmark: Some(0xFF),
                        ..UdpSocketOptions::default()
                    };
                    let bound = Arc::new(UdpSocketFactory::new(opts).bind_tokio(self.orig_dst)?);
                    *guard = Some(Arc::clone(&bound));
                    bound
                }
            };
            reply_sock
                .send_to(buf, self.src)
                .await
                .map_err(ZurvanError::Io)
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.orig_dst)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        self.sessions.remove(&(self.src, self.orig_dst));
        Box::pin(async move {
            let mut guard = self.reply_socket.lock().await;
            *guard = None;
            Ok(())
        })
    }
}

impl Inbound for TproxyInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let _nft_guard: Option<TproxyGuard> =
                if self.auto_nftables && matches!(self.mode, TransparentMode::Tproxy { .. }) {
                    info!(
                        tag = %self.tag,
                        port = self.tproxy_cfg.tproxy_port,
                        "installing Linux nftables + ip rule TPROXY rules"
                    );
                    Some(TproxyGuard::apply_system(&self.tproxy_cfg)?)
                } else {
                    None
                };

            let (enable_tcp, enable_udp, is_tproxy) = match self.mode {
                TransparentMode::Tproxy {
                    enable_tcp,
                    enable_udp,
                } => (enable_tcp, enable_udp, true),
                TransparentMode::Redirect => (true, false, false),
            };

            let mut tasks = tokio::task::JoinSet::new();

            if enable_tcp {
                let tcp_opts = TcpListenerOptions {
                    reuse_addr: true,
                    transparent: is_tproxy,
                    ..TcpListenerOptions::default()
                };
                let listener = TcpListenerFactory::new(tcp_opts).bind_tokio(self.bind_addr)?;
                info!(
                    tag = %self.tag,
                    addr = %self.bind_addr,
                    mode = if is_tproxy { "tproxy-tcp" } else { "redirect-tcp" },
                    "transparent TCP inbound listening"
                );
                let tag = self.tag.clone();
                let handler = Arc::clone(&self.handler);
                let tcp_cancel = cancel.clone();
                tasks.spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            () = tcp_cancel.cancelled() => break,
                            accepted = listener.accept() => {
                                let (stream, peer) = match accepted {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        warn!(tag = %tag, error = %err, "transparent TCP accept failed");
                                        continue;
                                    }
                                };
                                let orig_dst = if is_tproxy {
                                    stream.local_addr().map_err(ZurvanError::Io)
                                } else {
                                    get_original_dst(&stream)
                                };
                                let orig_dst = match orig_dst {
                                    Ok(dst) => dst,
                                    Err(err) => {
                                        debug!(tag = %tag, %peer, error = %err, "failed to recover original destination");
                                        continue;
                                    }
                                };
                                let meta = SessionMeta::new(
                                    Network::Tcp,
                                    peer,
                                    Address::from_socket_addr(orig_dst),
                                    tag.as_str(),
                                );
                                let h = Arc::clone(&handler);
                                let conn_cancel = tcp_cancel.child_token();
                                tokio::spawn(async move {
                                    if let Err(err) = h.handle_tcp(meta, Box::new(stream), conn_cancel).await {
                                        debug!(error = %err, "transparent TCP session ended");
                                    }
                                });
                            }
                        }
                    }
                    Ok::<(), ZurvanError>(())
                });
            }

            if enable_udp {
                let udp_opts = UdpSocketOptions {
                    reuse_addr: true,
                    transparent: true,
                    ..UdpSocketOptions::default()
                };
                let socket = UdpSocketFactory::new(udp_opts).bind_tokio(self.bind_addr)?;
                if cfg!(target_os = "linux") {
                    enable_udp_recv_origdstaddr(&socket)?;
                }
                info!(
                    tag = %self.tag,
                    addr = %self.bind_addr,
                    "transparent UDP inbound listening"
                );
                let tag = self.tag.clone();
                let handler = Arc::clone(&self.handler);
                let udp_cancel = cancel.clone();
                tasks.spawn(async move {
                    let sessions: Arc<DashMap<(SocketAddr, SocketAddr), mpsc::Sender<Bytes>>> =
                        Arc::new(DashMap::new());
                    let mut buf = vec![0_u8; 65_535];
                    loop {
                        tokio::select! {
                            biased;
                            () = udp_cancel.cancelled() => break,
                            res = recv_tproxy_udp(&socket, &mut buf) => {
                                let (n, src, orig_dst) = match res {
                                    Ok(v) => v,
                                    Err(err) => {
                                        warn!(tag = %tag, error = %err, "TPROXY UDP recv failed");
                                        continue;
                                    }
                                };
                                let key = (src, orig_dst);
                                let payload = Bytes::copy_from_slice(&buf[..n]);
                                if let Some(tx) = sessions.get(&key) {
                                    let _ = tx.try_send(payload);
                                    continue;
                                }
                                const MAX_TPROXY_UDP_SESSIONS: usize = 4096;
                                if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
                                    sessions.retain(|_, tx| !tx.is_closed());
                                    if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
                                        continue;
                                    }
                                }
                                let (tx, rx) = mpsc::channel(128);
                                let _ = tx.try_send(payload);
                                sessions.insert(key, tx);
                                let conn = TproxyUdpPacketConn {
                                    src,
                                    orig_dst,
                                    rx: Mutex::new(rx),
                                    reply_socket: Mutex::new(None),
                                    sessions: Arc::clone(&sessions),
                                };
                                let meta = SessionMeta::new(
                                    Network::Udp,
                                    src,
                                    Address::from_socket_addr(orig_dst),
                                    tag.as_str(),
                                );
                                let h = Arc::clone(&handler);
                                let sess_cancel = udp_cancel.child_token();
                                tokio::spawn(async move {
                                    if let Err(err) = h.handle_udp(meta, Box::new(conn), sess_cancel).await {
                                        debug!(error = %err, "TPROXY UDP session ended");
                                    }
                                });
                            }
                        }
                    }
                    Ok::<(), ZurvanError>(())
                });
            }

            while let Some(res) = tasks.join_next().await {
                if let Ok(Err(err)) = res {
                    warn!(tag = %self.tag, error = %err, "transparent inbound task error");
                }
            }

            Ok(())
        })
    }
}
