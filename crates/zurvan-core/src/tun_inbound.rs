use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, Inbound, Network, PacketConn, Result, SessionMeta, ZurvanError,
};
use zurvan_proto::SessionHandler;
use zurvan_tun::{
    RouteGuard, TunConfig, TunDevice, TunNetStack, TunRouteConfig, TunStackConfig, TunUdpSession,
};

struct TunUdpPacketConn {
    peer: SocketAddr,
    target: Address,
    session: Mutex<TunUdpSession>,
}

impl TunUdpPacketConn {
    fn new(session: TunUdpSession) -> Self {
        let peer = session.peer_addr();
        let target = Address::from_socket_addr(session.target_addr());
        Self {
            peer,
            target,
            session: Mutex::new(session),
        }
    }
}

impl PacketConn for TunUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut guard = self.session.lock().await;
            let Some(pkt) = guard.recv().await else {
                return Err(ZurvanError::Closed("TUN UDP session closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.target.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if target != &self.target {
                debug!(
                    expected = %self.target,
                    actual = %target,
                    "TUN UDP send_to target differs from session target"
                );
            }
            let guard = self.session.lock().await;
            guard.send_reply(buf).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.peer)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct TunInbound {
    tag: String,
    tun_cfg: TunConfig,
    route_cfg: TunRouteConfig,
    stack_cfg: TunStackConfig,
    handler: Arc<dyn SessionHandler>,
    #[cfg(target_os = "linux")]
    preopened: std::sync::Mutex<Option<Arc<zurvan_tun::LinuxTunDevice>>>,
}

impl std::fmt::Debug for TunInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunInbound")
            .field("tag", &self.tag)
            .field("interface", &self.tun_cfg.name)
            .field("mtu", &self.tun_cfg.mtu)
            .field("auto_route", &self.route_cfg.auto_route)
            .finish_non_exhaustive()
    }
}

impl TunInbound {
    pub fn new(
        tag: String,
        tun_cfg: TunConfig,
        route_cfg: TunRouteConfig,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let broadcast_v4 = tun_cfg.inet4_address.map(|net| net.broadcast());
        Self {
            tag,
            tun_cfg,
            route_cfg,
            stack_cfg: TunStackConfig {
                broadcast_v4,
                ..TunStackConfig::default()
            },
            handler,
            #[cfg(target_os = "linux")]
            preopened: std::sync::Mutex::new(None),
        }
    }

    pub fn open_device_now(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let dev = Arc::new(zurvan_tun::LinuxTunDevice::open(&self.tun_cfg)?);
            if let Ok(mut guard) = self.preopened.lock() {
                *guard = Some(dev);
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos",
            target_os = "android"
        )))]
        {
            return Err(ZurvanError::Other(
                "live TUN device opening is implemented for Linux, Windows, macOS, and Android"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl Inbound for TunInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            #[cfg(target_os = "linux")]
            {
                let preopened = self
                    .preopened
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.take());
                let device = match preopened {
                    Some(dev) => dev,
                    None => Arc::new(zurvan_tun::LinuxTunDevice::open(&self.tun_cfg)?),
                };
                let mut route_cfg = self.route_cfg.clone();
                route_cfg.interface = device.name().to_owned();

                let route_guard: Option<RouteGuard> = if route_cfg.auto_route {
                    info!(
                        tag = %self.tag,
                        interface = %route_cfg.interface,
                        table = route_cfg.route_table,
                        fwmark = format_args!("{:#x}", route_cfg.bypass_fwmark),
                        "installing TUN system routes"
                    );
                    Some(RouteGuard::apply_system(&route_cfg)?)
                } else {
                    None
                };

                let res = run_tun_device_loop(
                    &self.tag,
                    Arc::clone(&device),
                    self.stack_cfg,
                    Arc::clone(&self.handler),
                    cancel,
                )
                .await;
                drop(route_guard);
                drop(device);
                res
            }
            #[cfg(target_os = "windows")]
            {
                let tun_cfg = self.tun_cfg.clone();
                let device = tokio::task::spawn_blocking(move || {
                    zurvan_tun::WindowsTunDevice::open(&tun_cfg)
                })
                .await
                .map_err(|err| {
                    ZurvanError::Other(format!("Windows TUN open task failed: {err}"))
                })??;
                if cancel.is_cancelled() {
                    drop(device);
                    return Ok(());
                }
                let mut route_cfg = self.route_cfg.clone();
                route_cfg.interface = device.name().to_owned();
                route_cfg.interface_luid = Some(device.adapter_luid());
                route_cfg.inet4_address = self.tun_cfg.inet4_address;
                route_cfg.inet6_address = self.tun_cfg.inet6_address;
                route_cfg.mtu = self.tun_cfg.mtu;
                if route_cfg.egress_if_index.is_none() {
                    route_cfg.egress_if_index = zurvan_net::default_outbound_if_index();
                }

                let route_guard: Option<RouteGuard> = if route_cfg.auto_route {
                    info!(
                        tag = %self.tag,
                        interface = %route_cfg.interface,
                        luid = device.adapter_luid(),
                        egress_if = ?route_cfg.egress_if_index,
                        "installing Windows Wintun IP, DNS, and split-default routes"
                    );
                    Some(RouteGuard::apply_system(&route_cfg)?)
                } else {
                    None
                };

                let device = Arc::new(device);
                let res = run_tun_device_loop(
                    &self.tag,
                    Arc::clone(&device),
                    self.stack_cfg,
                    Arc::clone(&self.handler),
                    cancel,
                )
                .await;
                drop(route_guard);
                drop(device);
                res
            }
            #[cfg(target_os = "macos")]
            {
                let device = zurvan_tun::MacOsTunDevice::open(&self.tun_cfg)?;
                let mut route_cfg = self.route_cfg.clone();
                route_cfg.interface = device.name().to_owned();
                route_cfg.inet4_address = self.tun_cfg.inet4_address;
                route_cfg.inet6_address = self.tun_cfg.inet6_address;
                route_cfg.mtu = self.tun_cfg.mtu;
                if route_cfg.egress_gateway.is_none()
                    && let Ok((_idx, _iface, gw)) = zurvan_net::detect_default_egress_gateway()
                {
                    route_cfg.egress_gateway = gw;
                }
                if route_cfg.macos_service.is_none() {
                    route_cfg.macos_service = crate::sysproxy::detect_macos_active_service().ok();
                }

                let route_guard: Option<RouteGuard> = if route_cfg.auto_route {
                    info!(
                        tag = %self.tag,
                        interface = %route_cfg.interface,
                        gateway = ?route_cfg.egress_gateway,
                        service = ?route_cfg.macos_service,
                        "installing macOS utun IP, Split-DNS, and split-default routes"
                    );
                    Some(RouteGuard::apply_system(&route_cfg)?)
                } else {
                    None
                };

                let device = Arc::new(device);
                let res = run_tun_device_loop(
                    &self.tag,
                    Arc::clone(&device),
                    self.stack_cfg,
                    Arc::clone(&self.handler),
                    cancel,
                )
                .await;
                drop(route_guard);
                drop(device);
                res
            }
            #[cfg(target_os = "android")]
            {
                let raw_fd = self
                    .tun_cfg
                    .raw_fd
                    .or_else(zurvan_tun::attached_tun_fd)
                    .ok_or_else(|| {
                        ZurvanError::Other(
                            "Android TUN mode requires a VpnService TUN fd (call zurvan_attach_tun_fd before start)".into(),
                        )
                    })?;
                let device = zurvan_tun::AndroidTunDevice::from_raw_fd(
                    &self.tun_cfg.name,
                    raw_fd,
                    self.tun_cfg.mtu,
                )?;

                run_tun_device_loop(
                    &self.tag,
                    Arc::new(device),
                    self.stack_cfg,
                    Arc::clone(&self.handler),
                    cancel,
                )
                .await
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos",
                target_os = "android"
            )))]
            {
                let _ = cancel;
                Err(ZurvanError::Other(
                    "live TUN device opening is implemented for Linux, Windows, macOS, and Android"
                        .into(),
                ))
            }
        })
    }
}

#[allow(clippy::too_many_lines)]
pub async fn run_tun_device_loop<D: TunDevice + 'static>(
    tag: &str,
    device: Arc<D>,
    stack_cfg: TunStackConfig,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let (stack, mut channels) = TunNetStack::new(stack_cfg);
    let stack = Arc::new(stack);
    let loop_cancel = cancel.child_token();

    info!(
        tag = %tag,
        interface = %device.name(),
        mtu = device.mtu(),
        "TUN packet loop started"
    );

    let egress_device = Arc::clone(&device);
    let egress_cancel = loop_cancel.clone();
    let egress_tag = tag.to_owned();
    let mut egress_rx = channels.egress_packets;
    let egress_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = egress_cancel.cancelled() => break,
                maybe_pkt = egress_rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        break;
                    };
                    if let Err(err) = egress_device.send_packet(pkt).await {
                        warn!(tag = %egress_tag, error = %err, "TUN device write failed");
                    }
                }
            }
        }
    });

    let ingress_device = Arc::clone(&device);
    let ingress_stack = Arc::clone(&stack);
    let ingress_cancel = loop_cancel.clone();
    let ingress_tag = tag.to_owned();
    let ingress_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = ingress_cancel.cancelled() => break,
                pkt_res = ingress_device.recv_packet() => {
                    match pkt_res {
                        Ok(pkt) => {
                            if let Err(err) = ingress_stack.ingest_packet(&pkt) {
                                debug!(tag = %ingress_tag, error = %err, "ignored non-TCP/UDP or malformed TUN packet");
                            }
                        }
                        Err(err) => {
                            warn!(tag = %ingress_tag, error = %err, "TUN device read ended");
                            ingress_cancel.cancel();
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut rto_tick = tokio::time::interval(Duration::from_millis(200));
    rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut reap_tick = tokio::time::interval(Duration::from_secs(30));
    reap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            () = loop_cancel.cancelled() => {
                info!(tag = %tag, interface = %device.name(), "TUN packet loop stopping");
                break;
            }
            _ = rto_tick.tick() => {
                let retransmitted = stack.retransmit_expired(Instant::now(), Duration::from_millis(200));
                if retransmitted > 0 {
                    debug!(tag = %tag, retransmitted, "retransmitted expired TUN TCP segments");
                }
            }
            _ = reap_tick.tick() => {
                let (tcp_p, udp_p) = stack.prune_stale_flows(Instant::now());
                if tcp_p > 0 || udp_p > 0 {
                    debug!(tag = %tag, tcp_pruned = tcp_p, udp_pruned = udp_p, "pruned stale TUN flows");
                }
            }
            maybe_tcp = channels.tcp_accept.recv() => {
                let Some(stream) = maybe_tcp else {
                    break;
                };
                let meta = SessionMeta::new(
                    Network::Tcp,
                    stream.peer_addr(),
                    Address::from_socket_addr(stream.target_addr()),
                    tag,
                );
                let h = Arc::clone(&handler);
                let conn_cancel = loop_cancel.child_token();
                tokio::spawn(async move {
                    if let Err(err) = h.handle_tcp(meta, Box::new(stream), conn_cancel).await {
                        debug!(error = %err, "TUN TCP session ended");
                    }
                });
            }
            maybe_udp = channels.udp_accept.recv() => {
                let Some(udp_sess) = maybe_udp else {
                    break;
                };
                let meta = SessionMeta::new(
                    Network::Udp,
                    udp_sess.peer_addr(),
                    Address::from_socket_addr(udp_sess.target_addr()),
                    tag,
                );
                let conn = TunUdpPacketConn::new(udp_sess);
                let h = Arc::clone(&handler);
                let conn_cancel = loop_cancel.child_token();
                tokio::spawn(async move {
                    if let Err(err) = h.handle_udp(meta, Box::new(conn), conn_cancel).await {
                        debug!(error = %err, "TUN UDP session ended");
                    }
                });
            }
        }
    }

    loop_cancel.cancel();
    egress_task.abort();
    ingress_task.abort();
    let _ = egress_task.await;
    let _ = ingress_task.await;

    Ok(())
}
