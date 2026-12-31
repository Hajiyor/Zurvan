use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, ConnectionTracker, Host, Inbound, RelayConfig, Result,
    RootCancellation, SessionMeta, ZurvanError, copy_bidirectional_with_hook,
};
use zurvan_config::{
    BlockMode as CfgBlockMode, Config, DnsTunnelProtocol, InboundConfig, InboundSettings,
    OutboundSettings, RouteRuleConfig, RuleAction as CfgRuleAction, TlsServerConfig,
    TransportConfig, validate_config,
};
use zurvan_dns::{
    DnsEngine, DnsEngineBuilder, DnsRouteRule, DnsUpstream, DoH3Upstream, DoHUpstream, DoQUpstream,
    DoTUpstream, FakeIpPool, FakeIpPoolConfig, FakeIpUpstream, SystemUpstream, TcpUpstream,
    UdpUpstream, answer_fakeip_dns_packet,
};
use zurvan_proto::{
    AnyTlsInbound, AnyTlsOutbound, AnyTlsOutboundConfig, AuthStore, BlockMode, BlockOutbound,
    DirectOutbound, DirectOutboundConfig, HttpInbound, HttpOutbound, HttpOutboundConfig,
    Hysteria2Inbound, Hysteria2Outbound, Hysteria2OutboundConfig, MixedInbound, ServerTransport,
    SessionHandler, ShadowTlsOutbound, ShadowTlsOutboundConfig, ShadowsocksInbound,
    ShadowsocksOutbound, ShadowsocksOutboundConfig, Socks5Inbound, Socks5Outbound,
    Socks5OutboundConfig, SshOutbound, SshOutboundConfig, TrojanInbound, TrojanOutbound,
    TrojanOutboundConfig, TrojanServer, TuicInbound, TuicOutbound, TuicOutboundConfig,
    TunnelInbound, VlessInbound, VlessOutbound, VlessOutboundConfig, VlessSecurity,
    VlessServerSecurity, VlessTransport, VlessUserTable, VmessInbound, VmessOutbound,
    VmessOutboundConfig, VmessSecurity, WireGuardInbound, WireGuardOutbound,
    WireGuardOutboundConfig, WireGuardPeerConfig,
};
use zurvan_route::{
    MmapRuleSet, RouteActionKind, RouteContext, Router, RuleSpec, SniffConfig,
    lookup_process_by_socket, sniff_stream,
};
use zurvan_tun::{TunConfig, TunRouteConfig};

use crate::observatory::{Observatory, ObservatoryGroupSpec};
use crate::outbound::{
    CircuitBreakerConfig, FallbackOutbound, GenerationCounter, LoadBalanceOutbound,
    LoadBalanceStrategy, OutboundManager, SelectorOutbound, UrlTestOutbound,
};
use crate::ping::DEFAULT_PING_URL;
use crate::tproxy_inbound::{TproxyInbound, TransparentMode};
use crate::tun_inbound::TunInbound;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerSpec {
    pub tag: String,
    pub bind_addr: SocketAddr,
}

impl ListenerSpec {
    pub fn from_inbound(inbound: &InboundConfig) -> Option<Self> {
        if let InboundSettings::Tun { interface_name, .. } = &inbound.settings {
            let synth_port = interface_name.as_deref().map_or(0, |name| {
                let hash = blake3::hash(name.as_bytes());
                let bytes = hash.as_bytes();
                u16::from_le_bytes([bytes[0], bytes[1]])
            });
            return Some(Self {
                tag: inbound.tag.clone(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), synth_port),
            });
        }
        let ip: IpAddr = inbound.listen.parse().ok()?;
        Some(Self {
            tag: inbound.tag.clone(),
            bind_addr: SocketAddr::new(ip, inbound.listen_port),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerDiff {
    pub unchanged: Vec<ListenerSpec>,

    pub added: Vec<ListenerSpec>,

    pub removed: Vec<ListenerSpec>,
}

pub fn diff_listeners(current: &[ListenerSpec], desired: &[ListenerSpec]) -> ListenerDiff {
    let cur_set: BTreeSet<&ListenerSpec> = current.iter().collect();
    let new_set: BTreeSet<&ListenerSpec> = desired.iter().collect();

    let unchanged = desired
        .iter()
        .filter(|s| cur_set.contains(s))
        .cloned()
        .collect();
    let added = desired
        .iter()
        .filter(|s| !cur_set.contains(s))
        .cloned()
        .collect();
    let removed = current
        .iter()
        .filter(|s| !new_set.contains(s))
        .cloned()
        .collect();

    ListenerDiff {
        unchanged,
        added,
        removed,
    }
}

pub struct CoreSnapshot {
    pub generation: u64,
    pub config: Config,
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundManager>,
    pub listeners: Vec<ListenerSpec>,
    pub fakeip: Option<Arc<FakeIpPool>>,
    pub dns_engine: Option<Arc<DnsEngine>>,
    pub inbound_sniff: BTreeMap<String, (bool, bool)>,
    pub has_process_rules: bool,
    pub has_wifi_rules: bool,
    pub relay_config: RelayConfig,
    pub reverse_portals: BTreeMap<String, Arc<zurvan_proto::ReversePortal>>,
}

impl std::fmt::Debug for CoreSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreSnapshot")
            .field("generation", &self.generation)
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ActiveListener {
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
    needs_teardown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    Reload,

    Shutdown,
}

struct LiveSessionHandler {
    snapshot: Arc<ArcSwap<CoreSnapshot>>,
    tracker: Arc<ConnectionTracker>,
    root_cancel: RootCancellation,
    user_stats:
        Arc<dashmap::DashMap<String, (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64)>>,
    inbound_stats:
        Arc<dashmap::DashMap<String, (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64)>>,
}

impl LiveSessionHandler {
    fn record_traffic(&self, meta: &SessionMeta, up: u64, down: u64) {
        if up == 0 && down == 0 {
            return;
        }
        let ib_entry = self
            .inbound_stats
            .entry(meta.inbound_tag.to_string())
            .or_insert_with(|| {
                (
                    std::sync::atomic::AtomicU64::new(0),
                    std::sync::atomic::AtomicU64::new(0),
                )
            });
        ib_entry
            .0
            .fetch_add(up, std::sync::atomic::Ordering::Relaxed);
        ib_entry
            .1
            .fetch_add(down, std::sync::atomic::Ordering::Relaxed);
        if let Some(uid) = &meta.user_id {
            let u_entry = self.user_stats.entry(uid.to_string()).or_insert_with(|| {
                (
                    std::sync::atomic::AtomicU64::new(0),
                    std::sync::atomic::AtomicU64::new(0),
                )
            });
            u_entry
                .0
                .fetch_add(up, std::sync::atomic::Ordering::Relaxed);
            u_entry
                .1
                .fetch_add(down, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl SessionHandler for LiveSessionHandler {
    #[allow(clippy::too_many_lines)]
    fn handle_tcp(
        &self,
        mut meta: SessionMeta,
        mut inbound_stream: BoxedStream,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let snap = self.snapshot.load_full();

            if meta.destination.port == 53 && (snap.dns_engine.is_some() || snap.fakeip.is_some()) {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let mut len_buf = [0_u8; 2];
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Ok(()),
                        res = inbound_stream.read_exact(&mut len_buf) => {
                            if res.is_err() {
                                return Ok(());
                            }
                            let qlen = usize::from(u16::from_be_bytes(len_buf));
                            if qlen == 0 || qlen > 4096 {
                                return Ok(());
                            }
                            let mut qbuf = vec![0_u8; qlen];
                            if inbound_stream.read_exact(&mut qbuf).await.is_err() {
                                return Ok(());
                            }
                            let reply_opt = if let Some(dns) = &snap.dns_engine {
                                dns.answer_raw_packet(&qbuf).await.ok()
                            } else if let Some(pool) = &snap.fakeip {
                                answer_fakeip_dns_packet(pool, &qbuf).ok().flatten()
                            } else {
                                None
                            };
                            if let Some(reply) = reply_opt
                                && let Ok(rlen) = u16::try_from(reply.len())
                            {
                                let _ = inbound_stream.write_all(&rlen.to_be_bytes()).await;
                                let _ = inbound_stream.write_all(&reply).await;
                                let _ = inbound_stream.flush().await;
                            }
                        }
                    }
                }
            }

            if let Host::Ip(ip) = meta.destination.host
                && let Some(pool) = &snap.fakeip
                && let Some(domain) = pool.lookup_domain(ip)
            {
                meta.destination.host = Host::Domain(domain.to_string());
            }

            if let Some(&(sniff_enabled, override_dst)) =
                snap.inbound_sniff.get(meta.inbound_tag.as_ref())
                && sniff_enabled
            {
                let (maybe_sniff, peeked) =
                    sniff_stream(inbound_stream, SniffConfig::default()).await?;
                inbound_stream = Box::new(peeked);
                if let Some(sniff_res) = maybe_sniff {
                    meta.sniffed_protocol = Some(sniff_res.protocol.as_str().to_owned());
                    if let Some(sniffed_domain) = sniff_res.domain
                        && (override_dst || matches!(meta.destination.host, Host::Ip(_)))
                    {
                        meta.destination.host = Host::Domain(sniffed_domain);
                    }
                }
            }

            let proc_info = if snap.has_process_rules {
                lookup_process_by_socket(meta.source, meta.network)
            } else {
                None
            };

            let (domain, dest_ip) = match &meta.destination.host {
                Host::Domain(d) => (Some(d.as_str()), None),
                Host::Ip(ip) => (None, Some(*ip)),
            };
            let (ssid, bssid) = if snap.has_wifi_rules {
                zurvan_route::current_wifi_info()
            } else {
                (None, None)
            };
            let ctx = RouteContext {
                inbound_tag: &meta.inbound_tag,
                network: meta.network,
                protocol: meta.sniffed_protocol.as_deref(),
                domain,
                dest_ip,
                dest_port: meta.destination.port,
                source_ip: Some(meta.source.ip()),
                source_port: Some(meta.source.port()),
                user_id: meta.user_id.as_deref(),
                process_name: proc_info.as_ref().map(|p| p.name.as_str()),
                process_uid: proc_info.as_ref().map(|p| p.uid),
                wifi_ssid: ssid.as_deref(),
                wifi_bssid: bssid.as_deref(),
            };
            let decision = snap.router.route(&ctx);
            match decision.action {
                RouteActionKind::Reject => {
                    warn!(
                        "from {} rejected tcp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                    return Err(ZurvanError::Other(format!(
                        "connection to {} rejected by routing rule",
                        meta.destination
                    )));
                }
                RouteActionKind::RejectDrop => {
                    warn!(
                        "from {} dropped tcp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                    return Ok(());
                }
                RouteActionKind::Route => {
                    info!(
                        "from {} accepted tcp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                }
            }

            if let Host::Domain(dom) = &meta.destination.host
                && let Some(portal) = snap.reverse_portals.get(dom)
            {
                let _ = portal.push_bridge_stream(inbound_stream).await;
                return Ok(());
            }

            let conn_cancel =
                zurvan_common::ConnectionCancellation::from_token(meta.id, cancel.child_token());
            let guard = self.tracker.try_register(meta.clone(), conn_cancel)?;

            let mut outbound_stream = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                res = snap.outbounds.dial_tcp_checked(&decision.outbound, &meta) => match res {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(
                            "from {} failed tcp:{} [{} -> {}]: {}",
                            meta.source, meta.destination, meta.inbound_tag, decision.outbound, err
                        );
                        return Err(err);
                    }
                },
            };

            let relay_res = copy_bidirectional_with_hook(
                &mut inbound_stream,
                &mut outbound_stream,
                &guard.counters(),
                &cancel,
                snap.relay_config,
                &zurvan_net::LinuxSpliceFastPath::default(),
            )
            .await;

            let stats_snap = guard.counters().snapshot();
            self.record_traffic(&meta, stats_snap.bytes_up, stats_snap.bytes_down);

            match relay_res {
                Ok(_)
                | Err(
                    ZurvanError::Timeout {
                        operation: "half-close" | "idle relay",
                        ..
                    }
                    | ZurvanError::Cancelled,
                ) => Ok(()),
                Err(err) => {
                    warn!(
                        "tcp:{} relay error [{} -> {}]: {}",
                        meta.destination, meta.inbound_tag, decision.outbound, err
                    );
                    Err(err)
                }
            }
        })
    }

    #[allow(clippy::too_many_lines)]
    fn handle_udp(
        &self,
        mut meta: SessionMeta,
        client_pkt: BoxedPacketConn,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let snap = self.snapshot.load_full();

            if meta.destination.port == 53 && (snap.dns_engine.is_some() || snap.fakeip.is_some()) {
                let mut dns_buf = vec![0_u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Ok(()),
                        res = client_pkt.recv_from(&mut dns_buf) => {
                            let (n, target) = match res {
                                Ok(pair) => pair,
                                Err(ZurvanError::Closed(_) | ZurvanError::Cancelled) => return Ok(()),
                                Err(err) => return Err(err),
                            };
                            if let Some(dns) = &snap.dns_engine {
                                if let Ok(reply) = dns.answer_raw_packet(&dns_buf[..n]).await {
                                    let _ = client_pkt.send_to(&reply, &target).await;
                                }
                            } else if let Some(pool) = &snap.fakeip
                                && let Ok(Some(reply)) = answer_fakeip_dns_packet(pool, &dns_buf[..n])
                            {
                                let _ = client_pkt.send_to(&reply, &target).await;
                            }
                        }
                    }
                }
            }

            if let Host::Ip(ip) = meta.destination.host
                && let Some(pool) = &snap.fakeip
                && let Some(domain) = pool.lookup_domain(ip)
            {
                meta.destination.host = Host::Domain(domain.to_string());
            }

            let proc_info = if snap.has_process_rules {
                lookup_process_by_socket(meta.source, meta.network)
            } else {
                None
            };

            let (domain, dest_ip) = match &meta.destination.host {
                Host::Domain(d) => (Some(d.as_str()), None),
                Host::Ip(ip) => (None, Some(*ip)),
            };
            let (ssid, bssid) = if snap.has_wifi_rules {
                zurvan_route::current_wifi_info()
            } else {
                (None, None)
            };
            let ctx = RouteContext {
                inbound_tag: &meta.inbound_tag,
                network: meta.network,
                protocol: None,
                domain,
                dest_ip,
                dest_port: meta.destination.port,
                source_ip: Some(meta.source.ip()),
                source_port: Some(meta.source.port()),
                user_id: meta.user_id.as_deref(),
                process_name: proc_info.as_ref().map(|p| p.name.as_str()),
                process_uid: proc_info.as_ref().map(|p| p.uid),
                wifi_ssid: ssid.as_deref(),
                wifi_bssid: bssid.as_deref(),
            };
            let decision = snap.router.route(&ctx);
            match decision.action {
                RouteActionKind::Reject => {
                    warn!(
                        "from {} rejected udp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                    return Err(ZurvanError::Other(format!(
                        "UDP connection to {} rejected by routing rule",
                        meta.destination
                    )));
                }
                RouteActionKind::RejectDrop => {
                    warn!(
                        "from {} dropped udp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                    return Ok(());
                }
                RouteActionKind::Route => {
                    info!(
                        "from {} accepted udp:{} [{} -> {}]",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound
                    );
                }
            }
            let outbound = snap.outbounds.get(&decision.outbound).ok_or_else(|| {
                ZurvanError::Other(format!("outbound '{}' not found", decision.outbound))
            })?;
            let svc = self.root_cancel.child_service(meta.inbound_tag.as_ref());
            let conn_cancel = svc.child_connection(meta.id);
            let _guard = self.tracker.try_register(meta.clone(), conn_cancel)?;
            let breaker = snap.outbounds.breaker(&decision.outbound);
            let dial_start = Instant::now();
            if let Some(b) = &breaker
                && !b.allow_request(dial_start)
            {
                return Err(ZurvanError::Other(format!(
                    "outbound '{}': circuit breaker open",
                    decision.outbound
                )));
            }
            let outbound_pkt = match outbound.dial_udp(&meta).await {
                Ok(pkt) => {
                    if let Some(b) = &breaker {
                        b.record_success(dial_start.elapsed());
                    }
                    pkt
                }
                Err(err) => {
                    // Never trip the shared TCP circuit breaker on UDP dial failures
                    // (e.g. TCP-only SOCKS5 outbounds rejecting UDP ASSOCIATE with REP=0x07).
                    warn!(
                        "from {} failed udp:{} [{} -> {}]: {}",
                        meta.source, meta.destination, meta.inbound_tag, decision.outbound, err
                    );
                    return Err(err);
                }
            };

            let mut up_buf = vec![0_u8; 65_535];
            let mut down_buf = vec![0_u8; 65_535];
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = client_pkt.recv_from(&mut up_buf) => {
                        let (n, target) = match res {
                            Ok(pair) => pair,
                            Err(ZurvanError::Closed(_) | ZurvanError::Cancelled) => return Ok(()),
                            Err(err) => {
                                warn!(
                                    "udp:{} client recv error [{} -> {}]: {}",
                                    meta.destination, meta.inbound_tag, decision.outbound, err
                                );
                                return Err(err);
                            }
                        };
                        if let Err(err) = outbound_pkt.send_to(&up_buf[..n], &target).await {
                            warn!(
                                "udp:{} packet send error to {} [{} -> {}]: {}",
                                meta.destination, target, meta.inbound_tag, decision.outbound, err
                            );
                            return Err(err);
                        }
                        self.record_traffic(&meta, n as u64, 0);
                    }
                    res = outbound_pkt.recv_from(&mut down_buf) => {
                        let (n, src) = match res {
                            Ok(pair) => pair,
                            Err(ZurvanError::Closed(_) | ZurvanError::Cancelled) => return Ok(()),
                            Err(ZurvanError::Io(io_err))
                                if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
                            {
                                return Ok(());
                            }
                            Err(err) => {
                                warn!(
                                    "udp:{} upstream recv error [{} -> {}]: {}",
                                    meta.destination, meta.inbound_tag, decision.outbound, err
                                );
                                return Err(err);
                            }
                        };
                        if let Err(err) = client_pkt.send_to(&down_buf[..n], &src).await {
                            warn!(
                                "udp:{} client send error from {} [{} -> {}]: {}",
                                meta.destination, src, meta.inbound_tag, decision.outbound, err
                            );
                            return Err(err);
                        }
                        self.record_traffic(&meta, 0, n as u64);
                    }
                }
            }
            Ok(())
        })
    }
}

enum LiveInboundUsers {
    Vless(Arc<zurvan_proto::VlessUserTable>),
    Trojan(Arc<zurvan_proto::TrojanServer>),
    Vmess(zurvan_proto::server_inbounds::VmessUserList),
    Shadowsocks {
        method: zurvan_proto::ShadowsocksMethod,
        users: zurvan_proto::server_inbounds::ShadowsocksUserList,
    },
    DnsTunnel(zurvan_proto::dns_tunnel_outbound::DnsTunnelUserMap),
    NamedSecret(zurvan_proto::server_inbounds::NamedSecretMap),
    Tuic(zurvan_proto::server_inbounds::TuicUserList),
    WireGuard(zurvan_proto::server_inbounds::WireGuardPeerList),
    Auth(Arc<zurvan_proto::AuthStore>),
}

pub struct ZurvanEngine {
    snapshot: Arc<ArcSwap<CoreSnapshot>>,
    generation: GenerationCounter,
    root_cancel: RootCancellation,
    bg_cancel: Mutex<CancellationToken>,
    observatory: Mutex<Option<Arc<Observatory>>>,
    tracker: Arc<ConnectionTracker>,
    active_listeners: Mutex<BTreeMap<ListenerSpec, ActiveListener>>,
    listener_hashes: Mutex<BTreeMap<String, [u8; 32]>>,
    reload_lock: tokio::sync::Mutex<()>,
    live_users: Arc<dashmap::DashMap<String, LiveInboundUsers>>,
    user_stats:
        Arc<dashmap::DashMap<String, (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64)>>,
    inbound_stats:
        Arc<dashmap::DashMap<String, (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64)>>,
    bind_sockets: bool,
}

impl std::fmt::Debug for ZurvanEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZurvanEngine")
            .field("generation", &self.generation.current())
            .field(
                "active_sessions",
                &self.tracker.snapshot().active_connections,
            )
            .finish_non_exhaustive()
    }
}

impl ZurvanEngine {
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        clippy::too_many_lines
    )]
    pub async fn start(
        config: Config,
        tracker: Arc<ConnectionTracker>,
        bind_sockets: bool,
    ) -> Result<Self> {
        validate_config(&config).map_err(|e| ZurvanError::Other(e.to_string()))?;
        let generation = GenerationCounter::default();
        let gen_id = generation.next();
        let router = Arc::new(build_router_from_config(&config)?);
        let (outbounds, obs_groups, ts_outbounds, obs_statuses) =
            build_outbounds_full_with_statuses(&config)?;
        let ts_dns_resolver = if ts_outbounds.is_empty() {
            None
        } else {
            Some(zurvan_dns::TailscaleDnsResolver::new())
        };
        if bind_sockets {
            sync_tailscale_outbounds(&ts_outbounds, ts_dns_resolver.as_ref(), &config).await?;
        }
        let listeners: Vec<ListenerSpec> = config
            .inbounds
            .iter()
            .filter_map(ListenerSpec::from_inbound)
            .collect();
        let initial_hashes = build_inbound_hashes(&config);

        let root_cancel = RootCancellation::new();
        let bg_token = root_cancel.token().child_token();
        let observatory_handle = if bind_sockets && !obs_groups.is_empty() {
            let obs = Arc::new(Observatory::with_statuses(
                Arc::clone(&outbounds),
                obs_groups,
                obs_statuses,
            ));
            drop(Arc::clone(&obs).spawn(bg_token.clone()));
            Some(obs)
        } else {
            None
        };
        let fakeip = build_fakeip_from_config(&config);
        let dns_engine = build_dns_engine_from_config(
            &config,
            fakeip.clone(),
            &outbounds,
            ts_dns_resolver.as_ref(),
        );
        let inbound_sniff = build_inbound_sniff_map(&config);
        let has_process_rules = config_has_process_rules(&config);
        let has_wifi_rules = config_has_wifi_rules(&config);
        let relay_config = build_relay_config(&config);
        let reverse_portals = build_reverse_portals(&config, &outbounds);
        let snap = Arc::new(ArcSwap::from_pointee(CoreSnapshot {
            generation: gen_id,
            config: config.clone(),
            router,
            outbounds,
            listeners: listeners.clone(),
            fakeip,
            dns_engine,
            inbound_sniff,
            has_process_rules,
            has_wifi_rules,
            relay_config,
            reverse_portals,
        }));

        if bind_sockets {
            spawn_remote_ruleset_refreshers(&config, &snap, &bg_token);
            spawn_derp_services(&config, &bg_token);
            spawn_reverse_bridges(&config, &snap, &tracker, &root_cancel, &bg_token);
        }

        let live_users = Arc::new(dashmap::DashMap::new());
        let user_stats = Arc::new(dashmap::DashMap::new());
        let inbound_stats = Arc::new(dashmap::DashMap::new());
        let mut active_map = BTreeMap::new();
        if bind_sockets {
            let handler: Arc<dyn SessionHandler> = Arc::new(LiveSessionHandler {
                snapshot: Arc::clone(&snap),
                tracker: Arc::clone(&tracker),
                root_cancel: root_cancel.clone(),
                user_stats: Arc::clone(&user_stats),
                inbound_stats: Arc::clone(&inbound_stats),
            });
            let needs_bypass = config.inbounds.iter().any(|ib| {
                matches!(
                    ib.settings,
                    InboundSettings::Tun { .. } | InboundSettings::Tproxy { .. }
                )
            });
            let upstream_ips = if needs_bypass {
                prewarm_and_collect_outbound_ips(&config).await
            } else {
                Vec::new()
            };
            configure_tun_egress_bypass(needs_bypass);
            for inbound_cfg in &config.inbounds {
                if let Some(spec) = ListenerSpec::from_inbound(inbound_cfg) {
                    let active = spawn_live_inbound(
                        inbound_cfg,
                        &spec,
                        &upstream_ips,
                        Arc::clone(&handler),
                        &live_users,
                        &root_cancel.token(),
                    )?;
                    active_map.insert(spec, active);
                }
            }
        }

        Ok(Self {
            snapshot: snap,
            generation,
            root_cancel,
            bg_cancel: Mutex::new(bg_token),
            observatory: Mutex::new(observatory_handle),
            tracker,
            active_listeners: Mutex::new(active_map),
            listener_hashes: Mutex::new(initial_hashes),
            reload_lock: tokio::sync::Mutex::new(()),
            live_users,
            user_stats,
            inbound_stats,
            bind_sockets,
        })
    }

    pub fn add_live_user(&self, inbound_tag: &str, id: &str, credential: &str) -> Result<()> {
        let Some(entry) = self.live_users.get(inbound_tag) else {
            return Err(ZurvanError::Other(format!(
                "inbound '{inbound_tag}' does not support live user mutation"
            )));
        };
        match entry.value() {
            LiveInboundUsers::Vless(table) => {
                let _ = table.insert_uuid_str(id.to_owned(), credential, None)?;
                Ok(())
            }
            LiveInboundUsers::Trojan(srv) => {
                srv.add_user_live(id.to_owned(), credential);
                Ok(())
            }
            LiveInboundUsers::Vmess(list) => {
                let parsed = uuid::Uuid::parse_str(credential)
                    .map_err(|e| ZurvanError::Protocol(format!("invalid VMess UUID: {e}")))?;
                if let Ok(mut g) = list.write() {
                    g.retain(|(n, _)| n != id);
                    g.push((id.to_owned(), *parsed.as_bytes()));
                }
                Ok(())
            }
            LiveInboundUsers::Shadowsocks { method, users } => {
                let key = zurvan_proto::server_inbounds::derive_shadowsocks_master_key(
                    *method, credential,
                )?;
                if let Ok(mut g) = users.write() {
                    g.retain(|(n, _)| n != id);
                    g.push((id.to_owned(), key));
                }
                Ok(())
            }
            LiveInboundUsers::DnsTunnel(users) => {
                users.retain(|_, v| v != id);
                users.insert(credential.to_owned(), id.to_owned());
                Ok(())
            }
            LiveInboundUsers::NamedSecret(users) => {
                users.insert(id.to_owned(), credential.to_owned());
                Ok(())
            }
            LiveInboundUsers::Tuic(users) => {
                let (uuid_str, pw) = credential
                    .split_once(':')
                    .map_or((credential, ""), |(u, p)| (u, p));
                let parsed = uuid::Uuid::parse_str(uuid_str)
                    .map_err(|e| ZurvanError::Protocol(format!("invalid TUIC UUID: {e}")))?;
                if let Ok(mut g) = users.write() {
                    g.retain(|(n, _, _)| n != id);
                    g.push((id.to_owned(), *parsed.as_bytes(), pw.to_owned()));
                }
                Ok(())
            }
            LiveInboundUsers::WireGuard(peers) => {
                use base64::Engine;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(credential.trim())
                    .map_err(|e| ZurvanError::Protocol(format!("invalid WireGuard pubkey: {e}")))?;
                if decoded.len() != 32 {
                    return Err(ZurvanError::Protocol(
                        "WireGuard peer public key must be 32 bytes".into(),
                    ));
                }
                let mut key = [0_u8; 32];
                key.copy_from_slice(&decoded);
                if let Ok(mut g) = peers.write() {
                    g.retain(|(n, _)| n != id);
                    g.push((id.to_owned(), key));
                }
                Ok(())
            }
            LiveInboundUsers::Auth(store) => {
                store.insert_live(id.to_owned(), credential.to_owned());
                Ok(())
            }
        }
    }

    pub fn remove_live_user(&self, id: &str) -> bool {
        let mut removed = false;
        for entry in self.live_users.iter() {
            match entry.value() {
                LiveInboundUsers::Vless(table) => {
                    if table.remove_by_name(id) {
                        removed = true;
                    }
                }
                LiveInboundUsers::Trojan(srv) => {
                    if srv.remove_user_by_name(id) {
                        removed = true;
                    }
                }
                LiveInboundUsers::Vmess(list) => {
                    if let Ok(mut g) = list.write() {
                        let before = g.len();
                        g.retain(|(n, _)| n != id);
                        if g.len() < before {
                            removed = true;
                        }
                    }
                }
                LiveInboundUsers::Shadowsocks { users, .. } => {
                    if let Ok(mut g) = users.write() {
                        let before = g.len();
                        g.retain(|(n, _)| n != id);
                        if g.len() < before {
                            removed = true;
                        }
                    }
                }
                LiveInboundUsers::DnsTunnel(users) => {
                    let before = users.len();
                    users.retain(|_, v| v != id);
                    if users.len() < before {
                        removed = true;
                    }
                }
                LiveInboundUsers::NamedSecret(users) => {
                    if users.remove(id).is_some() {
                        removed = true;
                    }
                }
                LiveInboundUsers::Tuic(users) => {
                    if let Ok(mut g) = users.write() {
                        let before = g.len();
                        g.retain(|(n, _, _)| n != id);
                        if g.len() < before {
                            removed = true;
                        }
                    }
                }
                LiveInboundUsers::WireGuard(peers) => {
                    if let Ok(mut g) = peers.write() {
                        let before = g.len();
                        g.retain(|(n, _)| n != id);
                        if g.len() < before {
                            removed = true;
                        }
                    }
                }
                LiveInboundUsers::Auth(store) => {
                    if store.remove(id) {
                        removed = true;
                    }
                }
            }
        }
        removed
    }

    pub fn query_user_stats(&self, reset: bool) -> Vec<(String, u64, u64)> {
        self.user_stats
            .iter()
            .map(|e| {
                let (up, down) = if reset {
                    (
                        e.value().0.swap(0, std::sync::atomic::Ordering::AcqRel),
                        e.value().1.swap(0, std::sync::atomic::Ordering::AcqRel),
                    )
                } else {
                    (
                        e.value().0.load(std::sync::atomic::Ordering::Relaxed),
                        e.value().1.load(std::sync::atomic::Ordering::Relaxed),
                    )
                };
                (e.key().clone(), up, down)
            })
            .collect()
    }

    pub fn query_inbound_stats(&self, reset: bool) -> Vec<(String, u64, u64)> {
        self.inbound_stats
            .iter()
            .map(|e| {
                let (up, down) = if reset {
                    (
                        e.value().0.swap(0, std::sync::atomic::Ordering::AcqRel),
                        e.value().1.swap(0, std::sync::atomic::Ordering::AcqRel),
                    )
                } else {
                    (
                        e.value().0.load(std::sync::atomic::Ordering::Relaxed),
                        e.value().1.load(std::sync::atomic::Ordering::Relaxed),
                    )
                };
                (e.key().clone(), up, down)
            })
            .collect()
    }

    pub fn snapshot(&self) -> Arc<CoreSnapshot> {
        self.snapshot.load_full()
    }

    pub fn tracker(&self) -> &Arc<ConnectionTracker> {
        &self.tracker
    }

    pub fn selectors(&self) -> Vec<(String, Arc<SelectorOutbound>)> {
        self.snapshot.load().outbounds.selectors()
    }

    pub fn observatory_snapshot(
        &self,
    ) -> BTreeMap<String, crate::observatory::ObservatoryNodeStatus> {
        self.observatory
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|obs| obs.snapshot()))
            .unwrap_or_default()
    }

    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        clippy::too_many_lines
    )]
    pub async fn reload(&self, new_config: Config) -> Result<ListenerDiff> {
        let _reload_guard = self.reload_lock.lock().await;
        validate_config(&new_config).map_err(|e| ZurvanError::Other(e.to_string()))?;

        let old_snap = self.snapshot.load_full();
        let new_listeners: Vec<ListenerSpec> = new_config
            .inbounds
            .iter()
            .filter_map(ListenerSpec::from_inbound)
            .collect();
        let new_hashes = build_inbound_hashes(&new_config);
        let diff = diff_listeners(&old_snap.listeners, &new_listeners);

        let new_router = Arc::new(build_router_from_config(&new_config)?);
        let (new_outbounds, obs_groups, ts_outbounds, obs_statuses) =
            build_outbounds_full_with_statuses(&new_config)?;
        let ts_dns_resolver = if ts_outbounds.is_empty() {
            None
        } else {
            Some(zurvan_dns::TailscaleDnsResolver::new())
        };
        if self.bind_sockets {
            sync_tailscale_outbounds(&ts_outbounds, ts_dns_resolver.as_ref(), &new_config).await?;
        }
        let gen_id = self.generation.next();

        let mut modified_specs: Vec<ListenerSpec> = Vec::new();
        if let Ok(old_hashes) = self.listener_hashes.lock() {
            for spec in &diff.unchanged {
                if old_hashes.get(&spec.tag) != new_hashes.get(&spec.tag) {
                    modified_specs.push(spec.clone());
                }
            }
        }

        let mut newly_bound: Vec<(ListenerSpec, ActiveListener)> = Vec::new();
        let mut restarted_bound: Vec<(ListenerSpec, ActiveListener)> = Vec::new();
        if self.bind_sockets {
            let handler: Arc<dyn SessionHandler> = Arc::new(LiveSessionHandler {
                snapshot: Arc::clone(&self.snapshot),
                tracker: Arc::clone(&self.tracker),
                root_cancel: self.root_cancel.clone(),
                user_stats: Arc::clone(&self.user_stats),
                inbound_stats: Arc::clone(&self.inbound_stats),
            });
            let needs_bypass = new_config.inbounds.iter().any(|ib| {
                matches!(
                    ib.settings,
                    InboundSettings::Tun { .. } | InboundSettings::Tproxy { .. }
                )
            });
            let upstream_ips = if needs_bypass {
                prewarm_and_collect_outbound_ips(&new_config).await
            } else {
                Vec::new()
            };
            configure_tun_egress_bypass(needs_bypass);
            for spec in &diff.added {
                if let Some(inbound_cfg) = new_config.inbounds.iter().find(|i| i.tag == spec.tag) {
                    match spawn_live_inbound(
                        inbound_cfg,
                        spec,
                        &upstream_ips,
                        Arc::clone(&handler),
                        &self.live_users,
                        &self.root_cancel.token(),
                    ) {
                        Ok(active) => newly_bound.push((spec.clone(), active)),
                        Err(err) => {
                            for (_, a) in newly_bound {
                                a.cancel.cancel();
                            }
                            return Err(err);
                        }
                    }
                }
            }
            for spec in &modified_specs {
                let old_handle = self
                    .active_listeners
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(spec));
                if let Some(old) = old_handle {
                    old.cancel.cancel();
                    let _ = tokio::time::timeout(Duration::from_millis(500), old.handle).await;
                }
                self.live_users.remove(&spec.tag);
                if let Some(inbound_cfg) = new_config.inbounds.iter().find(|i| i.tag == spec.tag) {
                    match spawn_live_inbound(
                        inbound_cfg,
                        spec,
                        &upstream_ips,
                        Arc::clone(&handler),
                        &self.live_users,
                        &self.root_cancel.token(),
                    ) {
                        Ok(active) => restarted_bound.push((spec.clone(), active)),
                        Err(err) => {
                            for (_, a) in newly_bound {
                                a.cancel.cancel();
                            }
                            for (_, a) in restarted_bound {
                                a.cancel.cancel();
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        let fakeip = build_fakeip_from_config(&new_config);
        let dns_engine = build_dns_engine_from_config(
            &new_config,
            fakeip.clone(),
            &new_outbounds,
            ts_dns_resolver.as_ref(),
        );
        let inbound_sniff = build_inbound_sniff_map(&new_config);
        let has_process_rules = config_has_process_rules(&new_config);
        let has_wifi_rules = config_has_wifi_rules(&new_config);
        let relay_config = build_relay_config(&new_config);
        let reverse_portals = build_reverse_portals(&new_config, &new_outbounds);
        let new_snap = Arc::new(CoreSnapshot {
            generation: gen_id,
            config: new_config.clone(),
            router: new_router,
            outbounds: Arc::clone(&new_outbounds),
            listeners: new_listeners,
            fakeip,
            dns_engine,
            inbound_sniff,
            has_process_rules,
            has_wifi_rules,
            relay_config,
            reverse_portals,
        });

        self.snapshot.store(new_snap);

        let new_bg_token = self.root_cancel.token().child_token();
        if let Ok(mut bg_guard) = self.bg_cancel.lock() {
            bg_guard.cancel();
            *bg_guard = new_bg_token.clone();
        }
        let new_obs = if self.bind_sockets && !obs_groups.is_empty() {
            let obs = Arc::new(Observatory::with_statuses(
                new_outbounds,
                obs_groups,
                obs_statuses,
            ));
            drop(Arc::clone(&obs).spawn(new_bg_token.clone()));
            Some(obs)
        } else {
            None
        };
        if let Ok(mut obs_guard) = self.observatory.lock() {
            *obs_guard = new_obs;
        }
        if self.bind_sockets {
            spawn_remote_ruleset_refreshers(&new_config, &self.snapshot, &new_bg_token);
            spawn_derp_services(&new_config, &new_bg_token);
            spawn_reverse_bridges(
                &new_config,
                &self.snapshot,
                &self.tracker,
                &self.root_cancel,
                &new_bg_token,
            );
        }

        if let Ok(mut map) = self.active_listeners.lock() {
            for (spec, active) in newly_bound {
                map.insert(spec, active);
            }
            for (spec, active) in restarted_bound {
                map.insert(spec, active);
            }
            for removed in &diff.removed {
                if let Some(old) = map.remove(removed) {
                    old.cancel.cancel();
                }
                self.live_users.remove(&removed.tag);
            }
        }
        if let Ok(mut hash_guard) = self.listener_hashes.lock() {
            *hash_guard = new_hashes;
        }

        info!(
            generation = gen_id,
            unchanged = diff.unchanged.len(),
            restarted = modified_specs.len(),
            added = diff.added.len(),
            removed = diff.removed.len(),
            "zero-downtime reload committed"
        );
        Ok(diff)
    }

    pub async fn shutdown(&self, drain_timeout: Duration) -> usize {
        self.shutdown_inner(drain_timeout, false).await
    }

    pub async fn shutdown_for_exit(&self, drain_timeout: Duration) -> usize {
        self.shutdown_inner(drain_timeout, true).await
    }

    async fn shutdown_inner(&self, drain_timeout: Duration, process_exit: bool) -> usize {
        if let Ok(bg_guard) = self.bg_cancel.lock() {
            bg_guard.cancel();
        }
        self.root_cancel.cancel();
        let handles: Vec<tokio::task::JoinHandle<()>> =
            if let Ok(mut map) = self.active_listeners.lock() {
                let listeners = std::mem::take(&mut *map);
                listeners
                    .into_values()
                    .filter_map(|listener| {
                        listener.cancel.cancel();
                        if !process_exit || listener.needs_teardown {
                            Some(listener.handle)
                        } else {
                            None
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };

        if !handles.is_empty() {
            let listener_deadline = Instant::now() + drain_timeout.max(Duration::from_secs(5));
            for handle in handles {
                let rem = listener_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(rem, handle).await;
            }
        }

        let mut remaining = self.tracker.snapshot().active_connections;
        if remaining > 0 {
            let session_deadline = Instant::now() + drain_timeout;
            while remaining > 0 && Instant::now() < session_deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
                remaining = self.tracker.snapshot().active_connections;
            }
        }
        if remaining > 0 {
            debug!(
                remaining,
                "graceful shutdown deadline expired with active sessions"
            );
        }
        configure_tun_egress_bypass(false);
        remaining
    }
}

fn configure_tun_egress_bypass(enabled: bool) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    zurvan_net::set_default_outbound_fwmark(enabled.then_some(0xFF));

    #[cfg(any(windows, target_os = "macos"))]
    {
        if enabled {
            match zurvan_net::detect_default_egress_interface() {
                Ok((if_idx, alias)) => {
                    info!(
                        if_index = if_idx,
                        interface = %alias,
                        "detected physical egress NIC for TUN loop prevention"
                    );
                    zurvan_net::set_default_outbound_if_index(Some(if_idx));
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        "failed to detect physical egress NIC; outbound sockets will not bind interface index"
                    );
                    zurvan_net::set_default_outbound_if_index(None);
                }
            }
        } else {
            zurvan_net::set_default_outbound_if_index(None);
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        windows,
        target_os = "macos"
    )))]
    let _ = enabled;
}

#[allow(clippy::too_many_lines)]
fn spawn_live_inbound(
    cfg: &InboundConfig,
    spec: &ListenerSpec,
    upstream_ips: &[IpAddr],
    handler: Arc<dyn SessionHandler>,
    live_users: &Arc<dashmap::DashMap<String, LiveInboundUsers>>,
    parent_cancel: &CancellationToken,
) -> Result<ActiveListener> {
    let child_cancel = parent_cancel.child_token();
    let run_cancel = child_cancel.clone();
    let tag = cfg.tag.clone();
    let bind_addr = spec.bind_addr;

    if !cfg.fallbacks.is_empty() {
        warn!(tag = %tag, count = cfg.fallbacks.len(), "inbound fallbacks are configured but not yet supported");
    }
    if let Some(fm) = &cfg.finalmask
        && !fm.udp.is_empty()
    {
        warn!(tag = %tag, count = fm.udp.len(), "inbound finalmask.udp is configured but not yet supported");
    }

    let inbound: Arc<dyn Inbound> = match &cfg.settings {
        InboundSettings::Mixed { users } => {
            let mut auth = AuthStore::new();
            for u in users {
                auth.insert(u.username.clone(), u.password.expose());
            }
            let ib = MixedInbound::new(tag.clone(), bind_addr, auth, handler);
            live_users.insert(tag.clone(), LiveInboundUsers::Auth(ib.auth_handle()));
            Arc::new(ib)
        }
        InboundSettings::Socks { users } => {
            let mut auth = AuthStore::new();
            for u in users {
                auth.insert(u.username.clone(), u.password.expose());
            }
            let ib = Socks5Inbound::new(tag.clone(), bind_addr, auth, handler);
            live_users.insert(tag.clone(), LiveInboundUsers::Auth(ib.auth_handle()));
            Arc::new(ib)
        }
        InboundSettings::Http { users } => {
            let mut auth = AuthStore::new();
            for u in users {
                auth.insert(u.username.clone(), u.password.expose());
            }
            let ib = HttpInbound::new(tag.clone(), bind_addr, auth, handler);
            live_users.insert(tag.clone(), LiveInboundUsers::Auth(ib.auth_handle()));
            Arc::new(ib)
        }
        InboundSettings::Vless {
            users,
            tls,
            decryption,
            transport,
        } => {
            let table = VlessUserTable::new();
            for u in users {
                table.insert_uuid_str(
                    u.name.clone().unwrap_or_else(|| u.uuid.expose().to_owned()),
                    u.uuid.expose(),
                    u.flow.clone(),
                )?;
            }
            let security = build_vless_server_security(tls.as_ref())?;
            let srv_transport = match transport.as_ref() {
                Some(TransportConfig::Ws { path, .. }) => ServerTransport::WebSocket {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::HttpUpgrade { path, .. }) => ServerTransport::HttpUpgrade {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::Xhttp { path, .. }) => ServerTransport::Xhttp {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::Grpc { service_name }) => ServerTransport::Grpc {
                    service_name: service_name.clone().unwrap_or_else(|| "grpc".to_owned()),
                },
                Some(TransportConfig::Mkcp { .. }) => {
                    warn!(tag = %tag, "VLESS inbound mKCP transport is not supported; falling back to raw");
                    ServerTransport::Raw
                }
                Some(TransportConfig::Meek { .. }) => {
                    warn!(tag = %tag, "VLESS inbound Meek transport is not supported; falling back to raw");
                    ServerTransport::Raw
                }
                _ => ServerTransport::Raw,
            };
            let dec_cfg = match decryption.as_ref().map(|s| s.expose().trim()) {
                Some(spec) if !spec.is_empty() && !spec.eq_ignore_ascii_case("none") => {
                    Some(zurvan_proto::vless::XrayVlessDecConfig::parse(spec)?)
                }
                _ => None,
            };
            let fm_steps = cfg
                .finalmask
                .as_ref()
                .map(|fm| build_finalmask_steps(&fm.tcp))
                .unwrap_or_default();
            let mut lopts = zurvan_net::TcpListenerOptions::default();
            if let Some(so) = &cfg.sockopt {
                if let Some(tfo) = so.tcp_fast_open {
                    lopts.fast_open_qlen = tfo.then_some(64);
                }
                if let Some(rp) = so.reuse_port {
                    lopts.reuse_port = rp;
                }
            }
            let ib = VlessInbound::new(tag.clone(), bind_addr, table, security, handler)
                .with_transport(srv_transport)
                .with_decryption(dec_cfg)
                .with_finalmask(fm_steps)
                .with_listener_options(lopts);
            live_users.insert(tag.clone(), LiveInboundUsers::Vless(ib.users_handle()));
            Arc::new(ib)
        }
        InboundSettings::Vmess {
            users,
            tls,
            transport,
        } => {
            let mut uuids = Vec::with_capacity(users.len());
            for u in users {
                let parsed = uuid::Uuid::parse_str(u.uuid.expose())
                    .map_err(|e| ZurvanError::Other(format!("invalid VMess UUID: {e}")))?;
                uuids.push(*parsed.as_bytes());
            }
            let tls_srv = build_tls_server_opt(tls.as_ref())?;
            let srv_transport = match transport.as_ref() {
                Some(TransportConfig::Ws { path, .. }) => ServerTransport::WebSocket {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::HttpUpgrade { path, .. }) => ServerTransport::HttpUpgrade {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::Xhttp { path, .. }) => ServerTransport::Xhttp {
                    path: path.clone().unwrap_or_else(|| "/".to_owned()),
                },
                Some(TransportConfig::Grpc { service_name }) => ServerTransport::Grpc {
                    service_name: service_name.clone().unwrap_or_default(),
                },
                Some(TransportConfig::Mkcp { .. }) => {
                    warn!(tag = %tag, "VMess inbound mKCP transport is not supported; falling back to raw");
                    ServerTransport::Raw
                }
                Some(TransportConfig::Meek { .. }) => {
                    warn!(tag = %tag, "VMess inbound Meek transport is not supported; falling back to raw");
                    ServerTransport::Raw
                }
                Some(TransportConfig::TcpHttp { .. }) | None => ServerTransport::Raw,
            };
            let ib = VmessInbound::new(
                tag.clone(),
                bind_addr,
                uuids,
                tls_srv,
                srv_transport,
                handler,
            );
            live_users.insert(tag.clone(), LiveInboundUsers::Vmess(ib.users_handle()));
            Arc::new(ib)
        }
        InboundSettings::WireGuard {
            private_key,
            peers,
            mtu,
        } => {
            if mtu.is_some() {
                warn!(tag = %tag, "WireGuard inbound mtu option is not yet applied");
            }
            use base64::Engine;
            let mut peer_keys = Vec::new();
            for pk in peers {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(pk.trim())
                    && bytes.len() == 32
                {
                    let mut arr = [0_u8; 32];
                    arr.copy_from_slice(&bytes);
                    peer_keys.push(arr);
                }
            }
            let mut wg_in = WireGuardInbound::new(tag.clone(), bind_addr, peer_keys, None, handler);
            if let Ok(raw_pk) =
                base64::engine::general_purpose::STANDARD.decode(private_key.expose().trim())
                && let Ok(pk_arr) = <[u8; 32]>::try_from(raw_pk)
            {
                wg_in = wg_in.with_private_key(pk_arr, None);
            }
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::WireGuard(wg_in.peers_handle()),
            );
            Arc::new(wg_in)
        }
        InboundSettings::Trojan {
            users,
            tls,
            transport,
        } => {
            if transport.is_some() {
                warn!(tag = %tag, "Trojan inbound transport option is not yet supported");
            }
            let mut srv = TrojanServer::new(None);
            for u in users {
                srv.add_user(
                    u.name.clone().unwrap_or_else(|| "trojan-user".to_owned()),
                    u.password.expose(),
                );
            }
            let tls_srv = build_tls_server_opt(tls.as_ref())?;
            let ib = TrojanInbound::new(tag.clone(), bind_addr, srv, tls_srv, handler);
            live_users.insert(tag.clone(), LiveInboundUsers::Trojan(ib.server_handle()));
            Arc::new(ib)
        }
        InboundSettings::Shadowsocks {
            method,
            password,
            users,
        } => {
            let extra: Vec<(String, String)> = users
                .iter()
                .map(|u| (u.name.clone(), u.password.expose().to_owned()))
                .collect();
            let ib = ShadowsocksInbound::new_multi(
                tag.clone(),
                bind_addr,
                method,
                password.expose(),
                &extra,
                handler,
            )?;
            let (ss_method, ss_users) = ib.users_handle();
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::Shadowsocks {
                    method: ss_method,
                    users: ss_users,
                },
            );
            Arc::new(ib)
        }
        InboundSettings::AnyTls { users, tls } => {
            let named: Vec<(String, String)> = users
                .iter()
                .enumerate()
                .map(|(i, u)| {
                    (
                        u.name.clone().unwrap_or_else(|| format!("anytls-user-{i}")),
                        u.password.expose().to_owned(),
                    )
                })
                .collect();
            let tls_srv = build_tls_server_opt(tls.as_ref())?;
            let ib = AnyTlsInbound::new(tag.clone(), bind_addr, &[], tls_srv, handler)
                .with_named_users(&named);
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
        InboundSettings::Hysteria2 {
            users,
            up_mbps,
            obfs,
            tls,
            ..
        } => {
            let resolver = build_sni_cert_resolver(tls.as_ref(), "hy2.zurvan.local")?;
            let named: Vec<(String, String)> = users
                .iter()
                .enumerate()
                .map(|(i, u)| {
                    (
                        u.name.clone().unwrap_or_else(|| format!("hy2-user-{i}")),
                        u.password.expose().to_owned(),
                    )
                })
                .collect();
            let obfs_pw = obfs
                .as_ref()
                .filter(|o| o.kind.eq_ignore_ascii_case("salamander"))
                .map(|o| o.password.expose().to_owned())
                .filter(|s| !s.is_empty());
            let ib = Hysteria2Inbound::new(tag.clone(), bind_addr, resolver, *up_mbps, handler)
                .with_obfs_password(obfs_pw)
                .with_named_users(&named);
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
        InboundSettings::Tuic { users, tls, .. } => {
            let resolver = build_sni_cert_resolver(tls.as_ref(), "tuic.zurvan.local")?;
            let tuic_users: Vec<(String, [u8; 16], String)> = users
                .iter()
                .enumerate()
                .filter_map(|(i, u)| {
                    uuid::Uuid::parse_str(u.uuid.expose()).ok().map(|id| {
                        (
                            u.name.clone().unwrap_or_else(|| format!("tuic-user-{i}")),
                            *id.as_bytes(),
                            u.password.expose().to_owned(),
                        )
                    })
                })
                .collect();
            let ib = TuicInbound::new(tag.clone(), bind_addr, resolver, handler)
                .with_named_users(tuic_users);
            live_users.insert(tag.clone(), LiveInboundUsers::Tuic(ib.users_handle()));
            Arc::new(ib)
        }
        InboundSettings::Tun {
            interface_name,
            inet4_address,
            inet6_address,
            mtu,
            auto_route,
            strict_route,
        } => {
            let mut tun_cfg = TunConfig::default();
            if let Some(name) = interface_name {
                tun_cfg.name.clone_from(name);
            }
            if let Some(m) = mtu {
                tun_cfg.mtu = *m;
            }
            if let Some(IpNet::V4(v4)) = inet4_address {
                tun_cfg.inet4_address = Some(*v4);
            }
            if let Some(IpNet::V6(v6)) = inet6_address {
                tun_cfg.inet6_address = Some(*v6);
            }
            let mut route_cfg = TunRouteConfig {
                interface: tun_cfg.name.clone(),
                auto_route: *auto_route,
                strict_route: *strict_route,
                ..TunRouteConfig::default()
            };
            for lan in [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
            ] {
                if let Ok(net) = lan.parse::<IpNet>() {
                    route_cfg.excluded_subnets.push(net);
                }
            }
            for &ip in upstream_ips {
                let net = IpNet::from(ip);
                if !route_cfg.excluded_subnets.contains(&net) {
                    route_cfg.excluded_subnets.push(net);
                }
            }
            let tun_in = TunInbound::new(tag.clone(), tun_cfg, route_cfg, handler);
            tun_in.open_device_now()?;
            Arc::new(tun_in)
        }
        InboundSettings::Tproxy { network } => {
            let net = network.as_deref().unwrap_or("tcp,udp").to_ascii_lowercase();
            let enable_tcp = net.contains("tcp") || net == "both" || net.is_empty();
            let enable_udp = net.contains("udp") || net == "both" || net.is_empty();
            let extra_bypass: Vec<String> = upstream_ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(format!("{v4}/32")),
                    IpAddr::V6(_) => None,
                })
                .collect();
            Arc::new(TproxyInbound::new(
                tag.clone(),
                bind_addr,
                TransparentMode::Tproxy {
                    enable_tcp,
                    enable_udp,
                },
                true,
                extra_bypass,
                handler,
            ))
        }
        InboundSettings::Redirect => Arc::new(TproxyInbound::new(
            tag.clone(),
            bind_addr,
            TransparentMode::Redirect,
            false,
            Vec::new(),
            handler,
        )),
        InboundSettings::Tunnel {
            target_host,
            target_port,
        } => {
            let target = if let Ok(ip) = target_host.parse::<IpAddr>() {
                zurvan_common::Address::from_socket_addr(SocketAddr::new(ip, *target_port))
            } else {
                zurvan_common::Address::from_domain(target_host.clone(), *target_port)
            };
            Arc::new(TunnelInbound::new(tag.clone(), bind_addr, target, handler))
        }
        InboundSettings::Tailscale {
            control_url,
            auth_key,
            hostname,
            state_dir,
            ephemeral,
            advertise_exit_node,
            advertise_routes,
            accept_routes,
        } => Arc::new(zurvan_proto::TailscaleInbound::new(
            zurvan_proto::TailscaleInboundConfig {
                tag: tag.clone(),
                bind_addr,
                control_url: control_url
                    .clone()
                    .unwrap_or_else(|| zurvan_proto::DEFAULT_CONTROL_URL.to_owned()),
                auth_key: auth_key.as_ref().map(|k| k.expose().to_owned()),
                hostname: hostname.clone().unwrap_or_else(|| "zurvan-exit".to_owned()),
                state_dir: state_dir.clone(),
                ephemeral: *ephemeral,
                advertise_exit_node: *advertise_exit_node,
                advertise_routes: advertise_routes.clone(),
                accept_routes: *accept_routes,
            },
            handler,
        )?),
        InboundSettings::DnsTunnel {
            protocol,
            domain,
            private_key,
            record_type,
            clientid_size,
            max_qname_len,
            dnstt_compat,
            mkey,
            encryption,
            alpn,
            tls,
            users,
            target_addr,
        } => {
            let kind = match protocol {
                DnsTunnelProtocol::Dnstt => zurvan_proto::DnsTunnelKind::Dnstt,
                DnsTunnelProtocol::Vaydns => zurvan_proto::DnsTunnelKind::Vaydns,
                DnsTunnelProtocol::Noizdns => zurvan_proto::DnsTunnelKind::Noizdns,
                DnsTunnelProtocol::Slipstream => zurvan_proto::DnsTunnelKind::Slipstream,
                DnsTunnelProtocol::Masterdns => zurvan_proto::DnsTunnelKind::Masterdns,
                DnsTunnelProtocol::Iodine => zurvan_proto::DnsTunnelKind::Iodine,
            };
            let rr = match record_type.as_deref() {
                Some(rt) => zurvan_transport::dns_tunnel::DnsRecordType::parse(rt)?,
                None => zurvan_transport::dns_tunnel::DnsRecordType::Txt,
            };
            let enc = match encryption.as_deref() {
                Some(e) => zurvan_transport::dns_tunnel::MasterDnsEncryption::parse(e)?,
                None => zurvan_transport::dns_tunnel::MasterDnsEncryption::ChaCha20Poly1305,
            };
            let (cert_pem, key_pem) = match tls.as_ref() {
                Some(t) => match (&t.certificate_path, &t.key_path) {
                    (Some(cp), Some(kp)) => (
                        Some(std::fs::read_to_string(cp)?),
                        Some(std::fs::read_to_string(kp)?),
                    ),
                    _ => (None, None),
                },
                None => (None, None),
            };
            let dns_users: Vec<(String, String)> = users
                .iter()
                .map(|u| (u.name.clone(), u.token.expose().to_owned()))
                .collect();
            let ib = zurvan_proto::DnsTunnelInbound::new(
                zurvan_proto::DnsTunnelInboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    kind,
                    domain: domain.clone(),
                    privkey_hex: private_key.as_ref().map(|s| s.expose().to_owned()),
                    record_type: rr,
                    clientid_size: clientid_size.unwrap_or(2),
                    max_qname_len: max_qname_len.unwrap_or(match protocol {
                        DnsTunnelProtocol::Vaydns => 240,
                        _ => 253,
                    }),
                    dnstt_compat: *dnstt_compat,
                    mkey: mkey.as_ref().map(|s| s.expose().to_owned()),
                    encryption: enc,
                    alpn: alpn.clone(),
                    cert_pem,
                    key_pem,
                    users: dns_users,
                    target_addr: target_addr.as_deref().and_then(|s| s.parse().ok()),
                },
                handler,
            );
            live_users.insert(tag.clone(), LiveInboundUsers::DnsTunnel(ib.users_handle()));
            Arc::new(ib)
        }
        InboundSettings::Masque { tls } => {
            let (cert_pem, key_pem) = load_pem_pair(tls)?;
            Arc::new(zurvan_proto::MasqueInbound::new(
                zurvan_proto::MasqueInboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    cert_pem,
                    key_pem,
                },
                handler,
            ))
        }
        InboundSettings::Naive { users, tls } => {
            let (cert_pem, key_pem) = load_pem_pair(tls)?;
            let ib = zurvan_proto::NaiveInbound::new(
                zurvan_proto::NaiveInboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    users: users
                        .iter()
                        .map(|u| (u.username.clone(), u.password.expose().to_owned()))
                        .collect(),
                    cert_pem,
                    key_pem,
                },
                handler,
            );
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
        InboundSettings::ShadowTls {
            version,
            handshake_server,
            handshake_port,
            passwords,
            detour,
        } => {
            let ib = zurvan_proto::ShadowTlsInbound::new(
                zurvan_proto::ShadowTlsInboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    version: *version,
                    handshake_server: handshake_server.clone(),
                    handshake_port: *handshake_port,
                    passwords: passwords.iter().map(|p| p.expose().to_owned()).collect(),
                    detour_target: detour
                        .as_deref()
                        .and_then(|d| d.parse::<zurvan_common::Address>().ok()),
                },
                handler,
            );
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
        InboundSettings::Hysteria1 {
            auth_str,
            up_mbps,
            down_mbps,
            tls,
        } => {
            let (cert_pem, key_pem) = load_pem_pair(tls)?;
            let ib = zurvan_proto::Hysteria1Inbound::new(
                zurvan_proto::Hysteria1InboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    auth_str: auth_str
                        .as_ref()
                        .map(|s| s.expose().to_owned())
                        .unwrap_or_default(),
                    up_mbps: up_mbps.unwrap_or(100),
                    down_mbps: down_mbps.unwrap_or(100),
                    cert_pem,
                    key_pem,
                },
                handler,
            );
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
        InboundSettings::Mieru {
            username,
            password,
            mtu,
        } => {
            let ib = zurvan_proto::MieruInbound::new(
                zurvan_proto::MieruInboundConfig {
                    tag: tag.clone(),
                    bind_addr,
                    username: username.clone(),
                    password: password.expose().to_owned(),
                    mtu: *mtu,
                },
                handler,
            );
            live_users.insert(
                tag.clone(),
                LiveInboundUsers::NamedSecret(ib.users_handle()),
            );
            Arc::new(ib)
        }
    };

    let needs_teardown = matches!(
        cfg.settings,
        InboundSettings::Tun { .. } | InboundSettings::Tproxy { .. }
    );
    let handle = tokio::spawn(async move {
        if let Err(err) = inbound.start(run_cancel).await {
            warn!(tag = %tag, addr = %bind_addr, error = %err, "inbound listener exited with error");
        }
    });

    Ok(ActiveListener {
        cancel: child_cancel,
        handle,
        needs_teardown,
    })
}

fn build_sni_cert_resolver(
    tls: Option<&TlsServerConfig>,
    fallback_sni: &str,
) -> Result<Arc<zurvan_tls::SniCertResolver>> {
    let cert_key = if let Some(t) = tls
        && let (Some(cert_path), Some(key_path)) = (&t.certificate_path, &t.key_path)
    {
        zurvan_tls::load_certified_key_from_files(cert_path, key_path)?
    } else {
        let sni = tls
            .and_then(|t| t.server_name.clone())
            .unwrap_or_else(|| fallback_sni.to_owned());
        let (cert_pem, key_pem) = zurvan_tls::generate_self_signed_pem(vec![sni])?;
        zurvan_tls::load_certified_key_from_pem(&cert_pem, &key_pem)?
    };
    Ok(zurvan_tls::SniCertResolver::new(
        Some(cert_key),
        std::collections::HashMap::new(),
    ))
}

fn load_pem_pair(tls: &zurvan_config::TlsServerConfig) -> Result<(Vec<u8>, Vec<u8>)> {
    if let (Some(cert_p), Some(key_p)) = (&tls.certificate_path, &tls.key_path) {
        let cert = std::fs::read(cert_p)?;
        let key = std::fs::read(key_p)?;
        return Ok((cert, key));
    }
    let sni = tls
        .server_name
        .clone()
        .unwrap_or_else(|| "localhost".to_owned());
    zurvan_tls::generate_self_signed_pem(vec![sni])
}

fn build_tls_server_opt(
    tls: Option<&TlsServerConfig>,
) -> Result<Option<Arc<zurvan_tls::TlsServer>>> {
    let Some(t) = tls else {
        return Ok(None);
    };
    if !t.enabled {
        return Ok(None);
    }
    let resolver = build_sni_cert_resolver(Some(t), "zurvan.local")?;
    let alpn = if t.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    let srv = zurvan_tls::TlsServer::new(
        resolver,
        zurvan_tls::TlsServerOptions {
            alpn,
            client_ca_pem: None,
        },
    )?;
    Ok(Some(Arc::new(srv)))
}

fn build_vless_server_security(tls: Option<&TlsServerConfig>) -> Result<VlessServerSecurity> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use std::net::ToSocketAddrs as _;

    let Some(t) = tls else {
        return Ok(VlessServerSecurity::None);
    };
    if !t.enabled {
        return Ok(VlessServerSecurity::None);
    }
    if let Some(r) = &t.reality
        && r.enabled
    {
        let raw_key = URL_SAFE_NO_PAD
            .decode(r.private_key.expose().trim())
            .or_else(|_| URL_SAFE.decode(r.private_key.expose().trim()))
            .or_else(|_| STANDARD.decode(r.private_key.expose().trim()))
            .map_err(|e| {
                ZurvanError::Protocol(format!("invalid REALITY private_key base64: {e}"))
            })?;
        let key_bytes: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| ZurvanError::Protocol("REALITY private_key must be 32 bytes".into()))?;
        let mut short_ids = Vec::with_capacity(r.short_ids.len());
        for sid in &r.short_ids {
            if !sid.expose().is_empty() {
                short_ids.push(zurvan_tls::parse_short_id_hex(sid.expose())?);
            }
        }
        let server_names = t
            .server_name
            .clone()
            .map_or_else(|| vec![r.handshake_server.clone()], |s| vec![s]);
        let dest = (r.handshake_server.as_str(), r.handshake_port)
            .to_socket_addrs()
            .map_err(|e| {
                ZurvanError::Other(format!(
                    "failed to resolve REALITY handshake_server '{}:{}': {e}",
                    r.handshake_server, r.handshake_port
                ))
            })?
            .next()
            .ok_or_else(|| {
                ZurvanError::Other(format!(
                    "REALITY handshake_server '{}:{}' resolved to no addresses",
                    r.handshake_server, r.handshake_port
                ))
            })?;
        let srv = zurvan_tls::RealityServer::new(zurvan_tls::RealityServerConfig {
            private_key: zurvan_crypto::SecretKey::new(key_bytes),
            short_ids,
            dest,
            server_names,
            max_time_diff_secs: 60,
            handshake_timeout: Duration::from_secs(10),
        });
        return Ok(VlessServerSecurity::Reality(Arc::new(srv)));
    }
    match build_tls_server_opt(Some(t))? {
        Some(srv) => Ok(VlessServerSecurity::Tls(srv)),
        None => Ok(VlessServerSecurity::None),
    }
}

pub fn build_outbounds_from_config(cfg: &Config) -> Result<Arc<OutboundManager>> {
    let (mgr, _groups) = build_outbounds_with_observatory(cfg)?;
    Ok(mgr)
}

pub fn build_outbounds_with_observatory(
    cfg: &Config,
) -> Result<(Arc<OutboundManager>, Vec<ObservatoryGroupSpec>)> {
    let (mgr, obs_groups, _, _) = build_outbounds_full_with_statuses(cfg)?;
    Ok((mgr, obs_groups))
}

fn build_inbound_hashes(cfg: &Config) -> BTreeMap<String, [u8; 32]> {
    cfg.inbounds
        .iter()
        .map(|ib| {
            let bytes = serde_json::to_vec(ib).unwrap_or_else(|_| format!("{ib:?}").into_bytes());
            let hash = blake3::hash(&bytes);
            (ib.tag.clone(), *hash.as_bytes())
        })
        .collect()
}

fn config_has_process_rules(cfg: &Config) -> bool {
    let check = |rules: &[RouteRuleConfig]| {
        rules
            .iter()
            .any(|r| !r.process_name.is_empty() || !r.process_uid.is_empty())
    };
    check(&cfg.route.rules) || cfg.route.sub_rules.values().any(|rs| check(rs))
}

fn config_has_wifi_rules(cfg: &Config) -> bool {
    let check = |rules: &[RouteRuleConfig]| {
        rules
            .iter()
            .any(|r| !r.wifi_ssid.is_empty() || !r.wifi_bssid.is_empty())
    };
    check(&cfg.route.rules) || cfg.route.sub_rules.values().any(|rs| check(rs))
}

fn seed_tailscale_dns_resolver(
    ts_outbounds: &[(Arc<zurvan_proto::TailscaleOutbound>, bool)],
    cfg: &Config,
    resolver: &zurvan_dns::TailscaleDnsResolver,
) {
    let mut hostnames: BTreeSet<String> = BTreeSet::new();
    for ob in &cfg.outbounds {
        if let OutboundSettings::Tailscale {
            hostname,
            exit_node,
            ..
        } = &ob.settings
        {
            if let Some(h) = hostname {
                hostnames.insert(h.clone());
            }
            if let Some(en) = exit_node {
                hostnames.insert(en.clone());
            }
        }
    }
    for ib in &cfg.inbounds {
        if let InboundSettings::Tailscale { hostname, .. } = &ib.settings
            && let Some(h) = hostname
        {
            hostnames.insert(h.clone());
        }
    }
    let mut updates: Vec<(String, Vec<IpAddr>)> = Vec::new();
    for name in &hostnames {
        for (ts_ob, _) in ts_outbounds {
            let ips = ts_ob.resolve_magic_dns(name);
            if !ips.is_empty() {
                updates.push((name.clone(), ips));
                break;
            }
        }
    }
    if !updates.is_empty() {
        resolver.update_entries(updates);
    }
}

async fn sync_tailscale_outbounds(
    ts_outbounds: &[(Arc<zurvan_proto::TailscaleOutbound>, bool)],
    ts_dns_resolver: Option<&zurvan_dns::TailscaleDnsResolver>,
    cfg: &Config,
) -> Result<()> {
    for (ts_ob, needs_blocking_login) in ts_outbounds {
        if *needs_blocking_login {
            ts_ob.sync_now().await?;
            if let Some(resolver) = ts_dns_resolver {
                seed_tailscale_dns_resolver(ts_outbounds, cfg, resolver);
            }
        } else {
            let bg_ts = Arc::clone(ts_ob);
            let bg_resolver = ts_dns_resolver.cloned();
            let bg_list: Vec<(Arc<zurvan_proto::TailscaleOutbound>, bool)> = ts_outbounds
                .iter()
                .map(|(o, b)| (Arc::clone(o), *b))
                .collect();
            let bg_cfg = cfg.clone();
            tokio::spawn(async move {
                if let Err(err) = bg_ts.sync_now().await {
                    warn!(
                        error = %err,
                        "Tailscale background control plane sync failed; will retry on traffic"
                    );
                } else if let Some(resolver) = bg_resolver.as_ref() {
                    seed_tailscale_dns_resolver(&bg_list, &bg_cfg, resolver);
                }
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::type_complexity)]
fn build_outbounds_full_with_statuses(
    cfg: &Config,
) -> Result<(
    Arc<OutboundManager>,
    Vec<ObservatoryGroupSpec>,
    Vec<(Arc<zurvan_proto::TailscaleOutbound>, bool)>,
    Arc<dashmap::DashMap<String, crate::observatory::ObservatoryNodeStatus>>,
)> {
    let mgr = Arc::new(OutboundManager::new(CircuitBreakerConfig::default()));
    let obs_statuses: Arc<dashmap::DashMap<String, crate::observatory::ObservatoryNodeStatus>> =
        Arc::new(dashmap::DashMap::new());
    let mut ts_outbounds = Vec::new();
    let mut dial_mode_set = false;

    for ob in &cfg.outbounds {
        let built: Arc<dyn zurvan_common::Outbound> = match &ob.settings {
            OutboundSettings::Direct {
                bind_interface,
                routing_mark,
                domain_strategy,
            } => {
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not supported on direct outbound");
                }
                let mut direct_cfg = DirectOutboundConfig {
                    tag: ob.tag.clone(),
                    ..DirectOutboundConfig::default()
                };
                if let Some(iface) = bind_interface {
                    direct_cfg.happy_eyeballs.tcp_options.bind_interface = Some(iface.clone());
                    direct_cfg.happy_eyeballs.udp_options.bind_interface = Some(iface.clone());
                }
                if let Some(mark) = routing_mark {
                    direct_cfg.happy_eyeballs.tcp_options.fwmark = Some(*mark);
                    direct_cfg.happy_eyeballs.udp_options.fwmark = Some(*mark);
                }
                if let Some(ds) = domain_strategy {
                    direct_cfg.happy_eyeballs.strategy = match ds {
                        zurvan_config::DomainStrategy::PreferIpv4 => {
                            zurvan_net::DomainStrategy::PreferIpv4
                        }
                        zurvan_config::DomainStrategy::PreferIpv6 => {
                            zurvan_net::DomainStrategy::PreferIpv6
                        }
                        zurvan_config::DomainStrategy::Ipv4Only => {
                            zurvan_net::DomainStrategy::Ipv4Only
                        }
                        zurvan_config::DomainStrategy::Ipv6Only => {
                            zurvan_net::DomainStrategy::Ipv6Only
                        }
                        zurvan_config::DomainStrategy::AsIs => zurvan_net::DomainStrategy::AsIs,
                    };
                }
                Arc::new(DirectOutbound::new(direct_cfg))
            }
            OutboundSettings::Block { mode } => {
                let m = match mode {
                    CfgBlockMode::Silent => BlockMode::Silent,
                    CfgBlockMode::Rst => BlockMode::Rst,
                    CfgBlockMode::Nxdomain => BlockMode::Nxdomain,
                };
                Arc::new(BlockOutbound::new(ob.tag.clone(), m))
            }
            OutboundSettings::Vless {
                server,
                server_port,
                uuid,
                flow,
                encryption,
                tls,
                transport,
            } => {
                let parsed_uuid = uuid::Uuid::parse_str(uuid.expose()).map_err(|e| {
                    ZurvanError::Other(format!("invalid VLESS UUID in '{}': {e}", ob.tag))
                })?;
                let security = match tls {
                    Some(t) if t.enabled => {
                        if let Some(r) = &t.reality
                            && r.enabled
                        {
                            VlessSecurity::Reality {
                                server_name: t
                                    .server_name
                                    .clone()
                                    .unwrap_or_else(|| server.clone()),
                                public_key_b64: r.public_key.clone(),
                                short_id_hex: r
                                    .short_id
                                    .as_ref()
                                    .map(|s| s.expose().to_owned())
                                    .unwrap_or_default(),
                            }
                        } else {
                            VlessSecurity::Tls {
                                server_name: t
                                    .server_name
                                    .clone()
                                    .unwrap_or_else(|| server.clone()),
                                alpn: t.alpn.clone(),
                                insecure: t.insecure,
                            }
                        }
                    }
                    _ => VlessSecurity::None,
                };
                let tr = match transport {
                    Some(TransportConfig::Ws { path, host, .. }) => VlessTransport::Ws {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::TcpHttp { path, host }) => VlessTransport::TcpHttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::HttpUpgrade { path, host }) => {
                        VlessTransport::HttpUpgrade {
                            path: path.clone().unwrap_or_else(|| "/".to_owned()),
                            host: host.clone(),
                        }
                    }
                    Some(TransportConfig::Grpc { service_name }) => VlessTransport::Grpc {
                        service_name: service_name
                            .clone()
                            .unwrap_or_else(|| "GunService".to_owned()),
                        host: None,
                    },
                    Some(TransportConfig::Xhttp {
                        path, host, mode, ..
                    }) => VlessTransport::Xhttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                        mode: mode.clone(),
                    },
                    Some(TransportConfig::Mkcp { .. }) => {
                        warn!(tag = %ob.tag, "VLESS outbound mKCP transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    Some(TransportConfig::Meek { .. }) => {
                        warn!(tag = %ob.tag, "VLESS outbound Meek transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    None => VlessTransport::Raw,
                };
                let mut vless_ob = VlessOutbound::new(VlessOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    uuid: *parsed_uuid.as_bytes(),
                    flow: flow.clone(),
                    encryption: encryption.as_ref().map(|e| e.expose().to_owned()),
                    security,
                    transport: tr,
                    connect_timeout: Duration::from_secs(10),
                })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    vless_ob = vless_ob.with_dialer(dialer);
                }
                Arc::new(vless_ob)
            }
            OutboundSettings::Vmess {
                server,
                server_port,
                uuid,
                security: cipher_name,
                tls,
                transport,
            } => {
                let parsed_uuid = uuid::Uuid::parse_str(uuid.expose()).map_err(|e| {
                    ZurvanError::Other(format!("invalid VMess UUID in '{}': {e}", ob.tag))
                })?;
                let cipher = VmessSecurity::parse(cipher_name.as_deref().unwrap_or("auto"))?;
                let sec = match tls {
                    Some(t) if t.enabled => VlessSecurity::Tls {
                        server_name: t.server_name.clone().unwrap_or_else(|| server.clone()),
                        alpn: t.alpn.clone(),
                        insecure: t.insecure,
                    },
                    _ => VlessSecurity::None,
                };
                let tr = match transport {
                    Some(TransportConfig::Ws { path, host, .. }) => VlessTransport::Ws {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::TcpHttp { path, host }) => VlessTransport::TcpHttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::HttpUpgrade { path, host }) => {
                        VlessTransport::HttpUpgrade {
                            path: path.clone().unwrap_or_else(|| "/".to_owned()),
                            host: host.clone(),
                        }
                    }
                    Some(TransportConfig::Grpc { service_name }) => VlessTransport::Grpc {
                        service_name: service_name
                            .clone()
                            .unwrap_or_else(|| "GunService".to_owned()),
                        host: None,
                    },
                    Some(TransportConfig::Xhttp {
                        path, host, mode, ..
                    }) => VlessTransport::Xhttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                        mode: mode.clone(),
                    },
                    Some(TransportConfig::Mkcp { .. }) => {
                        warn!(tag = %ob.tag, "VMess outbound mKCP transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    Some(TransportConfig::Meek { .. }) => {
                        warn!(tag = %ob.tag, "VMess outbound Meek transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    None => VlessTransport::Raw,
                };
                let mut vmess_ob = VmessOutbound::new(VmessOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    uuid: *parsed_uuid.as_bytes(),
                    cipher,
                    security: sec,
                    transport: tr,
                    connect_timeout: Duration::from_secs(10),
                })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    vmess_ob = vmess_ob.with_dialer(dialer);
                }
                Arc::new(vmess_ob)
            }
            OutboundSettings::Socks {
                server,
                server_port,
                username,
                password,
            } => {
                let mut socks_ob = Socks5Outbound::new(Socks5OutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    username: username.clone(),
                    password: password.as_ref().map(|p| p.expose().to_owned()),
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    socks_ob = socks_ob.with_dialer(dialer);
                }
                Arc::new(socks_ob)
            }
            OutboundSettings::Http {
                server,
                server_port,
                username,
                password,
                tls,
            } => {
                if let Some(t) = tls
                    && t.enabled
                    && (t.server_name.is_some() || !t.alpn.is_empty() || t.insecure)
                {
                    warn!(
                        tag = %ob.tag,
                        "HTTP outbound TLS server_name/alpn/insecure options are not yet supported"
                    );
                }
                let mut http_ob = HttpOutbound::new(HttpOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    username: username.clone(),
                    password: password.as_ref().map(|p| p.expose().to_owned()),
                    tls: tls.as_ref().is_some_and(|t| t.enabled),
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    http_ob = http_ob.with_dialer(dialer);
                }
                Arc::new(http_ob)
            }
            OutboundSettings::WireGuard {
                server,
                server_port,
                private_key,
                peer_public_key,
                pre_shared_key,
                local_address,
                mtu,
            } => {
                use base64::Engine as _;
                use base64::engine::general_purpose::STANDARD;
                let decode32 = |b64: &str, label: &str| -> Result<[u8; 32]> {
                    let raw = STANDARD.decode(b64.trim()).map_err(|e| {
                        ZurvanError::Other(format!("invalid WireGuard {label} base64: {e}"))
                    })?;
                    raw.try_into().map_err(|_| {
                        ZurvanError::Other(format!("WireGuard {label} must be 32 bytes"))
                    })
                };
                let priv_bytes = decode32(private_key.expose(), "private_key")?;
                let pub_bytes = decode32(peer_public_key, "peer_public_key")?;
                let psk = match pre_shared_key {
                    Some(s) => Some(zurvan_crypto::SecretKey::new(decode32(
                        s.expose(),
                        "pre_shared_key",
                    )?)),
                    None => None,
                };
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on WireGuard outbound");
                }
                Arc::new(WireGuardOutbound::new(WireGuardOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    peer: WireGuardPeerConfig {
                        private_key: zurvan_crypto::SecretKey::new(priv_bytes),
                        peer_public_key: pub_bytes,
                        preshared_key: psk,
                        reserved: [0, 0, 0],
                        mtu: mtu.unwrap_or(1420),
                        keepalive_secs: 25,
                        amnezia: None,
                    },
                    local_addresses: local_address.iter().map(ToString::to_string).collect(),
                    connect_timeout: Duration::from_secs(10),
                })?)
            }
            OutboundSettings::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
            } => {
                let security = match tls {
                    Some(t) if t.enabled => {
                        if let Some(r) = &t.reality
                            && r.enabled
                        {
                            VlessSecurity::Reality {
                                server_name: t
                                    .server_name
                                    .clone()
                                    .unwrap_or_else(|| server.clone()),
                                public_key_b64: r.public_key.clone(),
                                short_id_hex: r
                                    .short_id
                                    .as_ref()
                                    .map(|s| s.expose().to_owned())
                                    .unwrap_or_default(),
                            }
                        } else {
                            VlessSecurity::Tls {
                                server_name: t
                                    .server_name
                                    .clone()
                                    .unwrap_or_else(|| server.clone()),
                                alpn: t.alpn.clone(),
                                insecure: t.insecure,
                            }
                        }
                    }
                    _ => VlessSecurity::Tls {
                        server_name: server.clone(),
                        alpn: Vec::new(),
                        insecure: false,
                    },
                };
                let tr = match transport {
                    Some(TransportConfig::Ws { path, host, .. }) => VlessTransport::Ws {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::TcpHttp { path, host }) => VlessTransport::TcpHttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                    },
                    Some(TransportConfig::HttpUpgrade { path, host }) => {
                        VlessTransport::HttpUpgrade {
                            path: path.clone().unwrap_or_else(|| "/".to_owned()),
                            host: host.clone(),
                        }
                    }
                    Some(TransportConfig::Grpc { service_name }) => VlessTransport::Grpc {
                        service_name: service_name
                            .clone()
                            .unwrap_or_else(|| "GunService".to_owned()),
                        host: None,
                    },
                    Some(TransportConfig::Xhttp {
                        path, host, mode, ..
                    }) => VlessTransport::Xhttp {
                        path: path.clone().unwrap_or_else(|| "/".to_owned()),
                        host: host.clone(),
                        mode: mode.clone(),
                    },
                    Some(TransportConfig::Mkcp { .. }) => {
                        warn!(tag = %ob.tag, "Trojan outbound mKCP transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    Some(TransportConfig::Meek { .. }) => {
                        warn!(tag = %ob.tag, "Trojan outbound Meek transport is not supported; falling back to raw");
                        VlessTransport::Raw
                    }
                    None => VlessTransport::Raw,
                };
                let mut trojan_ob = TrojanOutbound::new(TrojanOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    password: password.expose().to_owned(),
                    security,
                    transport: tr,
                    connect_timeout: Duration::from_secs(10),
                })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    trojan_ob = trojan_ob.with_dialer(dialer);
                }
                Arc::new(trojan_ob)
            }
            OutboundSettings::Shadowsocks {
                server,
                server_port,
                method,
                password,
            } => {
                let mut ss_ob = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    method: method.clone(),
                    password: password.expose().to_owned(),
                    connect_timeout: Duration::from_secs(10),
                })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    ss_ob = ss_ob.with_dialer(dialer);
                }
                Arc::new(ss_ob)
            }
            OutboundSettings::ShadowTls {
                server,
                server_port,
                password,
                sni,
                version,
            } => {
                let mut stls_ob = ShadowTlsOutbound::new(ShadowTlsOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    password: password.expose().to_owned(),
                    sni: sni.clone().unwrap_or_else(|| server.clone()),
                    version: version.unwrap_or(3),
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    stls_ob = stls_ob.with_dialer(dialer);
                }
                Arc::new(stls_ob)
            }
            OutboundSettings::Ssh {
                server,
                server_port,
                user,
                password,
                private_key,
                private_key_path,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
                client_version,
                keepalive_interval_secs,
                keepalive_max,
            } => {
                let ssh_cfg = SshOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    user: user.clone(),
                    password: password.as_ref().map(|s| s.expose().to_owned()),
                    private_key: private_key.as_ref().map(|s| s.expose().to_owned()),
                    private_key_path: private_key_path.clone(),
                    private_key_passphrase: private_key_passphrase
                        .as_ref()
                        .map(|s| s.expose().to_owned()),
                    host_key: host_key.clone(),
                    host_key_algorithms: host_key_algorithms.clone(),
                    insecure_ignore_host_key: false,
                    client_version: client_version
                        .clone()
                        .unwrap_or_else(|| "SSH-2.0-Zurvan_0.1.1".to_owned()),
                    keepalive_interval: keepalive_interval_secs
                        .map(Duration::from_secs)
                        .or(Some(Duration::from_secs(30))),
                    keepalive_max: keepalive_max.unwrap_or(3),
                    connect_timeout: Duration::from_secs(10),
                };
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    Arc::new(SshOutbound::with_dialer(ssh_cfg, dialer))
                } else {
                    Arc::new(SshOutbound::new(ssh_cfg))
                }
            }
            OutboundSettings::DnsTunnel {
                protocol,
                domain,
                resolvers,
                pubkey,
                record_type,
                clientid_size,
                max_qname_len,
                dnstt_compat,
                cert,
                alpn,
                sni,
                mkey,
                auth_token,
                encryption,
                schedule,
                ..
            } => {
                let kind = match protocol {
                    DnsTunnelProtocol::Dnstt => zurvan_proto::DnsTunnelKind::Dnstt,
                    DnsTunnelProtocol::Vaydns => zurvan_proto::DnsTunnelKind::Vaydns,
                    DnsTunnelProtocol::Noizdns => zurvan_proto::DnsTunnelKind::Noizdns,
                    DnsTunnelProtocol::Slipstream => zurvan_proto::DnsTunnelKind::Slipstream,
                    DnsTunnelProtocol::Masterdns => zurvan_proto::DnsTunnelKind::Masterdns,
                    DnsTunnelProtocol::Iodine => zurvan_proto::DnsTunnelKind::Iodine,
                };
                let rr = match record_type.as_deref() {
                    Some(rt) => zurvan_transport::dns_tunnel::DnsRecordType::parse(rt)?,
                    None => zurvan_transport::dns_tunnel::DnsRecordType::Txt,
                };
                let enc = match encryption.as_deref() {
                    Some(e) => zurvan_transport::dns_tunnel::MasterDnsEncryption::parse(e)?,
                    None => zurvan_transport::dns_tunnel::MasterDnsEncryption::ChaCha20Poly1305,
                };
                let sched = match schedule.as_deref().map(str::to_ascii_lowercase).as_deref() {
                    Some("round-robin" | "rr") => {
                        zurvan_transport::dns_tunnel::ResolverSchedule::RoundRobin
                    }
                    Some("multipath") => zurvan_transport::dns_tunnel::ResolverSchedule::Multipath,
                    Some("duplicate") => zurvan_transport::dns_tunnel::ResolverSchedule::Duplicate,
                    _ => zurvan_transport::dns_tunnel::ResolverSchedule::LowestRtt,
                };
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on DnsTunnel outbound");
                }
                Arc::new(zurvan_proto::DnsTunnelOutbound::new(
                    zurvan_proto::DnsTunnelOutboundConfig {
                        tag: ob.tag.clone(),
                        kind,
                        domain: domain.clone(),
                        resolvers: resolvers.clone(),
                        pubkey_hex: pubkey.clone(),
                        record_type: rr,
                        clientid_size: clientid_size.unwrap_or(2),
                        max_qname_len: max_qname_len.unwrap_or(match protocol {
                            DnsTunnelProtocol::Vaydns => 240,
                            _ => 253,
                        }),
                        dnstt_compat: *dnstt_compat,
                        cert_pem: cert.clone(),
                        alpn: alpn.clone(),
                        sni: sni.clone(),
                        mkey: mkey.as_ref().map(|s| s.expose().to_owned()),
                        encryption: enc,
                        schedule: sched,
                        timeout: Duration::from_secs(5),
                        auth_token: auth_token.as_ref().map(|s| s.expose().to_owned()),
                    },
                )?)
            }
            OutboundSettings::AnyTls {
                server,
                server_port,
                password,
                tls,
            } => {
                if tls.as_ref().is_some_and(|t| t.insecure) {
                    warn!(tag = %ob.tag, "AnyTLS outbound tls.insecure option is not yet supported");
                }
                let mut anytls_ob = AnyTlsOutbound::new(AnyTlsOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    password: password.expose().to_owned(),
                    server_name: tls
                        .as_ref()
                        .and_then(|t| t.server_name.clone())
                        .unwrap_or_else(|| server.clone()),
                    alpn: tls.as_ref().map(|t| t.alpn.clone()).unwrap_or_default(),
                    connect_timeout: Duration::from_secs(10),
                })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    anytls_ob = anytls_ob.with_dialer(dialer);
                }
                Arc::new(anytls_ob)
            }
            OutboundSettings::Tailscale {
                control_url,
                auth_key,
                hostname,
                state_dir,
                ephemeral,
                exit_node,
                exit_node_allow_lan_access,
                accept_routes,
                udp_timeout_secs,
                derp_url,
                derp_only,
            } => {
                let effective_control_url = control_url
                    .clone()
                    .unwrap_or_else(|| zurvan_proto::DEFAULT_CONTROL_URL.to_owned());
                let effective_state_dir = state_dir.clone().or_else(|| {
                    if *ephemeral {
                        None
                    } else {
                        zurvan_proto::TailscaleNodeState::default_state_dir(&effective_control_url)
                    }
                });
                let needs_blocking_login = auth_key.is_none()
                    && effective_state_dir
                        .as_ref()
                        .is_none_or(|d| !d.join("zurvan-tailscale-state.json").exists());
                let mut ts_ob =
                    zurvan_proto::TailscaleOutbound::new(zurvan_proto::TailscaleOutboundConfig {
                        tag: ob.tag.clone(),
                        control_url: effective_control_url,
                        auth_key: auth_key.as_ref().map(|k| k.expose().to_owned()),
                        hostname: hostname
                            .clone()
                            .unwrap_or_else(|| "zurvan-client".to_owned()),
                        state_dir: effective_state_dir,
                        ephemeral: *ephemeral,
                        exit_node: exit_node.clone(),
                        exit_node_allow_lan_access: *exit_node_allow_lan_access,
                        accept_routes: *accept_routes,
                        udp_timeout: Duration::from_secs(udp_timeout_secs.unwrap_or(60)),
                        derp_url: derp_url.clone(),
                        derp_only: *derp_only,
                    })?;
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    ts_ob = ts_ob.with_dialer(dialer);
                }
                let ts_arc = Arc::new(ts_ob);
                ts_outbounds.push((Arc::clone(&ts_arc), needs_blocking_login));
                ts_arc
            }
            OutboundSettings::Masque {
                server,
                server_port,
                sni,
                uri_template,
                mtu,
            } => {
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on Masque outbound");
                }
                Arc::new(zurvan_proto::MasqueOutbound::new(
                    zurvan_proto::MasqueOutboundConfig {
                        tag: ob.tag.clone(),
                        server: server.clone(),
                        server_port: *server_port,
                        sni: sni.clone().unwrap_or_else(|| server.clone()),
                        uri_template: uri_template
                            .clone()
                            .unwrap_or_else(|| "/.well-known/masque/ip/*/*/".to_owned()),
                        mtu: mtu.unwrap_or(1280),
                        ..zurvan_proto::MasqueOutboundConfig::default()
                    },
                ))
            }
            OutboundSettings::Naive {
                server,
                server_port,
                username,
                password,
                sni,
                insecure,
                padding,
            } => {
                let mut n = zurvan_proto::NaiveOutbound::new(zurvan_proto::NaiveOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    username: username.clone().unwrap_or_default(),
                    password: password
                        .as_ref()
                        .map(|p| p.expose().to_owned())
                        .unwrap_or_default(),
                    sni: sni.clone().unwrap_or_else(|| server.clone()),
                    insecure: *insecure,
                    padding: *padding,
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    n = n.with_dialer(dialer);
                }
                Arc::new(n)
            }
            OutboundSettings::Tor {
                executable_path,
                data_directory,
                extra_args,
                socks_addr,
            } => {
                let parsed_socks = socks_addr
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9050)));
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on Tor outbound");
                }
                Arc::new(zurvan_proto::TorOutbound::new(
                    zurvan_proto::TorOutboundConfig {
                        tag: ob.tag.clone(),
                        executable_path: executable_path.clone(),
                        data_directory: data_directory.clone(),
                        extra_args: extra_args.clone(),
                        socks_addr: parsed_socks,
                        ..zurvan_proto::TorOutboundConfig::default()
                    },
                ))
            }
            OutboundSettings::Hysteria1 {
                server,
                server_port,
                sni,
                auth_str,
                obfs,
                up_mbps,
                down_mbps,
                insecure,
            } => {
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on Hysteria1 outbound");
                }
                Arc::new(zurvan_proto::Hysteria1Outbound::new(
                    zurvan_proto::Hysteria1OutboundConfig {
                        tag: ob.tag.clone(),
                        server: server.clone(),
                        server_port: *server_port,
                        sni: sni.clone().unwrap_or_else(|| server.clone()),
                        auth_str: auth_str
                            .as_ref()
                            .map(|s| s.expose().to_owned())
                            .unwrap_or_default(),
                        obfs: obfs.as_ref().map(|s| s.expose().to_owned()),
                        up_mbps: up_mbps.unwrap_or(50),
                        down_mbps: down_mbps.unwrap_or(100),
                        insecure: *insecure,
                        connect_timeout: Duration::from_secs(10),
                    },
                ))
            }
            OutboundSettings::Mieru {
                server,
                server_port,
                username,
                password,
                mtu,
            } => {
                let mut m = zurvan_proto::MieruOutbound::new(zurvan_proto::MieruOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    username: username.clone(),
                    password: password.expose().to_owned(),
                    mtu: *mtu,
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    m = m.with_dialer(dialer);
                }
                Arc::new(m)
            }
            OutboundSettings::OpenVpn {
                server,
                server_port,
                username,
                password,
                sni,
            } => {
                let mut ov =
                    zurvan_proto::OpenVpnOutbound::new(zurvan_proto::OpenVpnOutboundConfig {
                        tag: ob.tag.clone(),
                        server: server.clone(),
                        server_port: *server_port,
                        username: username.clone(),
                        password: password.as_ref().map(|p| p.expose().to_owned()),
                        sni: sni.clone().unwrap_or_else(|| server.clone()),
                        connect_timeout: Duration::from_secs(10),
                    });
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    ov = ov.with_dialer(dialer);
                }
                Arc::new(ov)
            }
            OutboundSettings::OpenConnect {
                server,
                server_port,
                sni,
                cookie,
            } => {
                let mut oc = zurvan_proto::OpenConnectOutbound::new(
                    zurvan_proto::OpenConnectOutboundConfig {
                        tag: ob.tag.clone(),
                        server: server.clone(),
                        server_port: *server_port,
                        sni: sni.clone().unwrap_or_else(|| server.clone()),
                        cookie: cookie
                            .as_ref()
                            .map(|c| c.expose().to_owned())
                            .unwrap_or_default(),
                        connect_timeout: Duration::from_secs(10),
                    },
                );
                if let Some(detour_tag) = &ob.detour {
                    let dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(OutboundDnsDialer {
                        outbounds: Arc::clone(&mgr),
                        detour_tag: detour_tag.clone(),
                    });
                    oc = oc.with_dialer(dialer);
                }
                Arc::new(oc)
            }
            OutboundSettings::Hysteria2 {
                server,
                server_port,
                password,
                up_mbps,
                down_mbps,
                obfs,
                ports,
                hop_interval,
                tls,
            } => {
                let obfs_password = obfs
                    .as_ref()
                    .filter(|o| o.kind.eq_ignore_ascii_case("salamander"))
                    .map(|o| o.password.expose().to_owned())
                    .filter(|s| !s.is_empty());
                let hop_ports = ports
                    .as_deref()
                    .map(zurvan_transport::parse_port_hopping_spec)
                    .unwrap_or_default();
                let hop_secs = hop_interval.unwrap_or(30).max(5);
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on Hysteria2 outbound");
                }
                let mut hy2 = Hysteria2Outbound::new(Hysteria2OutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    password: password.expose().to_owned(),
                    server_name: tls
                        .as_ref()
                        .and_then(|t| t.server_name.clone())
                        .unwrap_or_else(|| server.clone()),
                    up_mbps: *up_mbps,
                    down_mbps: *down_mbps,
                    obfs_password,
                    hop_ports,
                    hop_interval: Duration::from_secs(hop_secs),
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(t) = tls {
                    if t.insecure {
                        hy2 = hy2.with_insecure(true);
                    }
                    if !t.alpn.is_empty() {
                        hy2 = hy2.with_alpn(t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect());
                    }
                }
                Arc::new(hy2)
            }
            OutboundSettings::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                tls,
            } => {
                let parsed_uuid = uuid::Uuid::parse_str(uuid.expose()).map_err(|e| {
                    ZurvanError::Other(format!("invalid TUIC UUID in '{}': {e}", ob.tag))
                })?;
                if ob.detour.is_some() {
                    warn!(tag = %ob.tag, "detour is not yet supported on TUIC outbound");
                }
                let mut tuic = TuicOutbound::new(TuicOutboundConfig {
                    tag: ob.tag.clone(),
                    server: server.clone(),
                    server_port: *server_port,
                    uuid: *parsed_uuid.as_bytes(),
                    password: password.expose().to_owned(),
                    server_name: tls
                        .as_ref()
                        .and_then(|t| t.server_name.clone())
                        .unwrap_or_else(|| server.clone()),
                    congestion_control: congestion_control.clone(),
                    connect_timeout: Duration::from_secs(10),
                });
                if let Some(t) = tls {
                    if t.insecure {
                        tuic = tuic.with_insecure(true);
                    }
                    if !t.alpn.is_empty() {
                        tuic =
                            tuic.with_alpn(t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect());
                    }
                }
                Arc::new(tuic)
            }
            _ => continue,
        };
        mgr.register_shared(built, ob.detour.clone());
    }

    let mut obs_groups = Vec::new();
    for ob in &cfg.outbounds {
        match &ob.settings {
            OutboundSettings::UrlTest {
                outbounds,
                url,
                interval_secs,
                tolerance_ms,
            } => {
                let tol = Duration::from_millis(tolerance_ms.unwrap_or(50));
                let group = Arc::new(UrlTestOutbound::new(
                    ob.tag.clone(),
                    outbounds.clone(),
                    tol,
                    Arc::clone(&mgr),
                )?);
                obs_groups.push(ObservatoryGroupSpec {
                    tag: ob.tag.clone(),
                    members: outbounds.clone(),
                    url: url.clone().unwrap_or_else(|| DEFAULT_PING_URL.to_owned()),
                    interval: Duration::from_secs(interval_secs.unwrap_or(180)),
                    timeout: Duration::from_secs(5),
                    group: Arc::clone(&group),
                });
                mgr.register_shared(group, ob.detour.clone());
            }
            OutboundSettings::Fallback { outbounds } => {
                let group = Arc::new(FallbackOutbound::new(
                    ob.tag.clone(),
                    outbounds.clone(),
                    Arc::clone(&mgr),
                ));
                mgr.register_shared(group, ob.detour.clone());
            }
            OutboundSettings::LoadBalance {
                outbounds,
                strategy,
            } => match strategy.as_deref() {
                Some("leastLoad" | "least-load" | "least_load") => {
                    let bal = Arc::new(crate::BalancerGroup::new(
                        ob.tag.clone(),
                        crate::BalancerStrategy::LeastLoad,
                        None,
                    ));
                    let group = Arc::new(BalancerOutbound {
                        tag: ob.tag.clone(),
                        members: outbounds.clone(),
                        balancer: bal,
                        mgr: Arc::clone(&mgr),
                        observatory_statuses: Arc::clone(&obs_statuses),
                    });
                    mgr.register_shared(group, ob.detour.clone());
                }
                Some("leastPing" | "least-ping" | "least_ping") => {
                    let bal = Arc::new(crate::BalancerGroup::new(
                        ob.tag.clone(),
                        crate::BalancerStrategy::LeastPing,
                        None,
                    ));
                    let group = Arc::new(BalancerOutbound {
                        tag: ob.tag.clone(),
                        members: outbounds.clone(),
                        balancer: bal,
                        mgr: Arc::clone(&mgr),
                        observatory_statuses: Arc::clone(&obs_statuses),
                    });
                    mgr.register_shared(group, ob.detour.clone());
                }
                Some("random") => {
                    let bal = Arc::new(crate::BalancerGroup::new(
                        ob.tag.clone(),
                        crate::BalancerStrategy::Random,
                        None,
                    ));
                    let group = Arc::new(BalancerOutbound {
                        tag: ob.tag.clone(),
                        members: outbounds.clone(),
                        balancer: bal,
                        mgr: Arc::clone(&mgr),
                        observatory_statuses: Arc::clone(&obs_statuses),
                    });
                    mgr.register_shared(group, ob.detour.clone());
                }
                other => {
                    let strat = match other {
                        Some("round-robin" | "round_robin") => LoadBalanceStrategy::RoundRobin,
                        _ => LoadBalanceStrategy::ConsistentHash,
                    };
                    let group = Arc::new(LoadBalanceOutbound::new(
                        ob.tag.clone(),
                        outbounds.clone(),
                        strat,
                        Arc::clone(&mgr),
                    ));
                    mgr.register_shared(group, ob.detour.clone());
                }
            },
            _ => {}
        }
    }
    for ob in &cfg.outbounds {
        if let OutboundSettings::Selector { outbounds, default } = &ob.settings {
            let initial = default
                .as_deref()
                .or_else(|| outbounds.first().map(String::as_str))
                .unwrap_or("direct");
            let group = Arc::new(SelectorOutbound::new(
                ob.tag.clone(),
                outbounds.clone(),
                initial,
                Arc::clone(&mgr),
            )?);
            mgr.register_selector(group, ob.detour.clone());
        }
    }

    for ob in &cfg.outbounds {
        if let Some(dm_spec) = ob.sockopt.as_ref().and_then(|s| s.dial_mode.as_deref()) {
            if dial_mode_set {
                warn!(
                    tag = %ob.tag,
                    dial_mode = %dm_spec,
                    "per-outbound dial_mode is applied globally from the first configured outbound; ignoring subsequent override"
                );
            } else if let Ok(parsed) = zurvan_net::DialModeOptions::parse(dm_spec) {
                zurvan_net::set_default_dial_mode(Some(parsed));
                dial_mode_set = true;
            }
        }
        if let Some(fm) = &ob.finalmask {
            if !fm.udp.is_empty() {
                warn!(
                    tag = %ob.tag,
                    count = fm.udp.len(),
                    "outbound finalmask.udp is configured but not yet supported"
                );
            }
            if !fm.tcp.is_empty()
                && let Some(existing) = mgr.get(&ob.tag)
            {
                let steps = build_finalmask_steps(&fm.tcp);
                if !steps.is_empty() {
                    let wrapped = Arc::new(crate::outbound::FinalmaskOutbound::new(
                        ob.tag.clone(),
                        existing,
                        steps,
                    ));
                    mgr.register_shared(wrapped, ob.detour.clone());
                }
            }
        }
        if let Some(fb) = ob
            .sockopt
            .as_ref()
            .and_then(|s| s.no_response_fallback.as_ref())
            && let Some(existing) = mgr.get(&ob.tag)
        {
            let wrapped = Arc::new(crate::outbound::NoResponseFallbackOutbound::new(
                ob.tag.clone(),
                existing,
                fb.dialer_proxy.clone(),
                Arc::clone(&mgr),
                Duration::from_millis(fb.wait_ms.max(100)),
                fb.max_buffer_size,
            ));
            mgr.register_shared(wrapped, ob.detour.clone());
        }
    }

    Ok((mgr, obs_groups, ts_outbounds, obs_statuses))
}

#[allow(clippy::too_many_lines)]
fn build_finalmask_steps(
    cfg_steps: &[zurvan_config::FinalmaskTcpStepConfig],
) -> Vec<zurvan_transport::TcpFinalmaskStep> {
    let mut out = Vec::new();
    for step in cfg_steps {
        match step {
            zurvan_config::FinalmaskTcpStepConfig::Merge {
                min_len,
                max_len,
                wait_ms,
            } => {
                let max_bytes = max_len.unwrap_or(16 * 1024);
                if let Some(m) = min_len {
                    warn!(
                        min_len = m,
                        max_bytes,
                        "finalmask merge min_len cannot map to packet count times; using times=2"
                    );
                }
                out.push(zurvan_transport::TcpFinalmaskStep::Merge(
                    zurvan_transport::TcpMergeConfig {
                        times: 2,
                        delay_ms: wait_ms.unwrap_or(5),
                        max_bytes,
                    },
                ));
            }
            zurvan_config::FinalmaskTcpStepConfig::Fragment {
                packets,
                lengths,
                delays,
                max_split,
            } => {
                let pkt = match packets.as_deref() {
                    Some("tlshello") | None => zurvan_transport::FragmentPackets::TlsHello,
                    Some(raw) => {
                        let (from, to) = zurvan_transport::parse_range_u64(raw).unwrap_or((1, 1));
                        zurvan_transport::FragmentPackets::Range { from, to }
                    }
                };
                let parsed_lengths: Vec<(usize, usize)> = lengths
                    .as_deref()
                    .map(|s| {
                        s.split(',')
                            .filter_map(|part| zurvan_transport::parse_range_usize(part).ok())
                            .collect()
                    })
                    .filter(|v: &Vec<_>| !v.is_empty())
                    .unwrap_or_else(|| vec![(10, 20)]);
                let parsed_delays: Vec<(u64, u64)> = delays
                    .as_deref()
                    .map(|s| {
                        s.split(',')
                            .filter_map(|part| zurvan_transport::parse_range_u64(part).ok())
                            .collect()
                    })
                    .filter(|v: &Vec<_>| !v.is_empty())
                    .unwrap_or_else(|| vec![(1, 5)]);
                let ms = max_split.unwrap_or(0);
                out.push(zurvan_transport::TcpFinalmaskStep::Fragment(
                    zurvan_transport::TcpFinalmaskFragmentConfig {
                        packets: pkt,
                        lengths: parsed_lengths,
                        delays_ms: parsed_delays,
                        max_split: (ms, ms),
                    },
                ));
            }
            zurvan_config::FinalmaskTcpStepConfig::Borrow { data } => {
                let bytes = data
                    .as_deref()
                    .and_then(|s| zurvan_transport::parse_hex_bytes(s).ok())
                    .unwrap_or_default();
                if !bytes.is_empty() {
                    out.push(zurvan_transport::TcpFinalmaskStep::Borrow(
                        zurvan_transport::TcpBorrowConfig {
                            borrow_bytes: bytes,
                        },
                    ));
                }
            }
            zurvan_config::FinalmaskTcpStepConfig::HeaderCustom {
                client_hex,
                server_hex,
            } => {
                let client_prefix = client_hex
                    .as_deref()
                    .and_then(|s| zurvan_transport::parse_hex_bytes(s).ok())
                    .unwrap_or_default();
                let server_prefix = server_hex
                    .as_deref()
                    .and_then(|s| zurvan_transport::parse_hex_bytes(s).ok())
                    .unwrap_or_default();
                out.push(zurvan_transport::TcpFinalmaskStep::HeaderCustom(
                    zurvan_transport::HeaderCustomMask {
                        client_prefix,
                        server_prefix,
                    },
                ));
            }
            zurvan_config::FinalmaskTcpStepConfig::Sudoku {
                password,
                ascii_bias,
            } => {
                let pw = password.as_ref().map_or("zurvan", |s| s.expose());
                out.push(zurvan_transport::TcpFinalmaskStep::Sudoku(
                    zurvan_transport::SudokuMask::new(pw, *ascii_bias),
                ));
            }
        }
    }
    out
}

fn build_fakeip_from_config(cfg: &Config) -> Option<Arc<FakeIpPool>> {
    let fake_cfg = cfg
        .dns
        .as_ref()
        .and_then(|d| d.fakeip.as_ref())
        .filter(|f| f.enabled)?;
    let mut pool_cfg = FakeIpPoolConfig::default();
    if let IpNet::V4(v4) = fake_cfg.inet4_range {
        pool_cfg.inet4_range = v4;
    }
    if let Some(IpNet::V6(v6)) = fake_cfg.inet6_range {
        pool_cfg.inet6_range = Some(v6);
    }
    Some(Arc::new(FakeIpPool::new(pool_cfg)))
}

fn build_inbound_sniff_map(cfg: &Config) -> BTreeMap<String, (bool, bool)> {
    cfg.inbounds
        .iter()
        .map(|ib| {
            // Fixed-target DNS tunnel inbounds forward opaque inner streams (e.g.
            // Shadowsocks/VLESS) to a local backend; sniffing them wastes latency
            // and would overwrite the IP `target_addr` with a sniffed SNI.
            let is_fixed_dns_tunnel = matches!(
                &ib.settings,
                InboundSettings::DnsTunnel {
                    target_addr: Some(_),
                    ..
                }
            );
            let entry = if is_fixed_dns_tunnel {
                (false, false)
            } else {
                (ib.sniff, ib.sniff_override_destination)
            };
            (ib.tag.clone(), entry)
        })
        .collect()
}

fn compile_rule_spec(
    rule: &RouteRuleConfig,
    loaded_rule_sets: &BTreeMap<String, Arc<MmapRuleSet>>,
) -> Option<RuleSpec> {
    let action = match rule.action {
        CfgRuleAction::Reject => RouteActionKind::Reject,
        CfgRuleAction::RejectDrop => RouteActionKind::RejectDrop,
        CfgRuleAction::Route | CfgRuleAction::Sniff | CfgRuleAction::Resolve => {
            RouteActionKind::Route
        }
    };
    let mut rule_sets: Vec<Arc<MmapRuleSet>> = Vec::with_capacity(rule.rule_set.len());
    let mut missing_rule_sets: Vec<&str> = Vec::new();
    for tag in &rule.rule_set {
        if let Some(rs) = loaded_rule_sets.get(tag) {
            rule_sets.push(Arc::clone(rs));
        } else {
            missing_rule_sets.push(tag.as_str());
        }
    }
    if !missing_rule_sets.is_empty() {
        warn!(
            missing = ?missing_rule_sets,
            outbound = %rule.outbound,
            "routing rule references unavailable rule-set(s)"
        );
    }
    // Never drop all rule_set predicates and accidentally compile an unconditional match-all rule.
    if !rule.rule_set.is_empty() && rule_sets.is_empty() {
        warn!(
            rule_sets = ?rule.rule_set,
            outbound = %rule.outbound,
            "skipping routing rule because none of its rule-sets loaded"
        );
        return None;
    }
    let networks: Vec<zurvan_common::Network> = rule
        .network
        .iter()
        .filter_map(|n| match n.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(zurvan_common::Network::Tcp),
            "udp" => Some(zurvan_common::Network::Udp),
            other => {
                warn!(network = %other, "ignoring unknown network in routing rule");
                None
            }
        })
        .collect();
    let port_ranges: Vec<(u16, u16)> = rule
        .port_range
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            let parsed =
                if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
                    match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        (Ok(lo), Ok(hi)) => Some((lo.min(hi), lo.max(hi))),
                        _ => None,
                    }
                } else {
                    trimmed.parse::<u16>().ok().map(|p| (p, p))
                };
            if parsed.is_none() {
                warn!(port_range = %trimmed, "ignoring invalid port_range in routing rule");
            }
            parsed
        })
        .collect();
    Some(RuleSpec {
        outbound: rule.outbound.clone(),
        action,
        sub_rule: rule.sub_rule.clone(),
        inbounds: rule.inbound.clone(),
        networks,
        protocols: rule.protocol.clone(),
        domains: rule.domain.clone(),
        domain_suffixes: rule.domain_suffix.clone(),
        domain_keywords: rule.domain_keyword.clone(),
        ip_cidrs: rule.ip_cidr.clone(),
        source_ip_cidrs: rule.source_ip_cidr.clone(),
        ports: rule.port.clone(),
        source_ports: rule.source_port.clone(),
        port_ranges,
        users: rule.user.clone(),
        process_names: rule.process_name.clone(),
        process_uids: rule.process_uid.clone(),
        wifi_ssids: rule.wifi_ssid.clone(),
        wifi_bssids: rule.wifi_bssid.clone(),
        rule_sets,
        ..RuleSpec::default()
    })
}

fn spawn_remote_ruleset_refreshers(
    cfg: &Config,
    snap: &Arc<ArcSwap<CoreSnapshot>>,
    cancel: &CancellationToken,
) {
    for rs in &cfg.route.rule_sets {
        let (Some(url), Some(path)) = (&rs.url, &rs.path) else {
            continue;
        };
        let interval_secs = rs.update_interval_secs.unwrap_or(86_400).max(60);
        let tag = rs.tag.clone();
        let url = url.clone();
        let path = path.clone();
        let snap_ref = Arc::clone(snap);
        let tok = cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    () = tok.cancelled() => break,
                    _ = ticker.tick() => {
                        match crate::subscription::fetch_and_compile_geodata(
                            &url,
                            &path,
                            Duration::from_secs(15),
                        )
                        .await
                        {
                            Ok(summary) => {
                                info!(
                                    tag = %tag,
                                    bytes = summary.bytes_written,
                                    "refreshed remote .zrs rule-set"
                                );
                                for _ in 0..3 {
                                    let cur = snap_ref.load_full();
                                    let rebuilt = match build_router_from_config(&cur.config) {
                                        Ok(r) => Arc::new(r),
                                        Err(err) => {
                                            warn!(tag = %tag, error = %err, "failed to rebuild router after rule-set refresh");
                                            break;
                                        }
                                    };
                                    let updated = Arc::new(CoreSnapshot {
                                        generation: cur.generation,
                                        config: cur.config.clone(),
                                        router: rebuilt,
                                        outbounds: Arc::clone(&cur.outbounds),
                                        listeners: cur.listeners.clone(),
                                        fakeip: cur.fakeip.clone(),
                                        dns_engine: cur.dns_engine.clone(),
                                        inbound_sniff: cur.inbound_sniff.clone(),
                                        has_process_rules: cur.has_process_rules,
                                        has_wifi_rules: cur.has_wifi_rules,
                                        relay_config: cur.relay_config,
                                        reverse_portals: cur.reverse_portals.clone(),
                                    });
                                    let prev = snap_ref.compare_and_swap(&cur, updated);
                                    if Arc::ptr_eq(&prev, &cur) {
                                        info!(tag = %tag, "swapped router with refreshed rule-set");
                                        break;
                                    }
                                }
                            }
                            Err(err) => warn!(
                                tag = %tag,
                                error = %err,
                                "remote rule-set refresh failed"
                            ),
                        }
                    }
                }
            }
        });
    }
}

fn build_router_from_config(cfg: &Config) -> Result<Router> {
    let default_tag = cfg
        .route
        .final_outbound
        .clone()
        .unwrap_or_else(|| "direct".to_owned());

    let mut loaded_rule_sets: BTreeMap<String, Arc<MmapRuleSet>> = BTreeMap::new();
    for rs_cfg in &cfg.route.rule_sets {
        if let Some(path) = &rs_cfg.path {
            match MmapRuleSet::open(path) {
                Ok(rs) => {
                    loaded_rule_sets.insert(rs_cfg.tag.clone(), Arc::new(rs));
                }
                Err(err) => {
                    warn!(
                        tag = %rs_cfg.tag,
                        path = %path.display(),
                        error = %err,
                        "failed to mmap .zrs rule-set (continuing without it)"
                    );
                }
            }
        }
    }

    let mut specs: Vec<RuleSpec> = Vec::new();
    if let Some(direct_tag) = cfg
        .outbounds
        .iter()
        .find(|o| matches!(o.settings, OutboundSettings::Direct { .. }))
        .map(|o| o.tag.clone())
    {
        for ib in &cfg.inbounds {
            if let InboundSettings::DnsTunnel {
                target_addr: Some(raw_ta),
                ..
            } = &ib.settings
                && let Ok(addr) = raw_ta.parse::<SocketAddr>()
                && addr.ip().is_loopback()
            {
                let has_explicit_rule = cfg
                    .route
                    .rules
                    .iter()
                    .any(|r| r.inbound.iter().any(|t| t == &ib.tag));
                if !has_explicit_rule {
                    specs.push(RuleSpec {
                        outbound: direct_tag.clone(),
                        action: RouteActionKind::Route,
                        inbounds: vec![ib.tag.clone()],
                        ip_cidrs: vec![IpNet::from(addr.ip())],
                        ports: vec![addr.port()],
                        ..RuleSpec::default()
                    });
                }
            }
        }
    }
    specs.extend(
        cfg.route
            .rules
            .iter()
            .filter_map(|r| compile_rule_spec(r, &loaded_rule_sets)),
    );

    let mut sub_specs: BTreeMap<String, Vec<RuleSpec>> = BTreeMap::new();
    for (name, rules) in &cfg.route.sub_rules {
        sub_specs.insert(
            name.clone(),
            rules
                .iter()
                .filter_map(|r| compile_rule_spec(r, &loaded_rule_sets))
                .collect(),
        );
    }

    Router::with_sub_rules(specs, sub_specs, default_tag)
}

fn parse_host_port_default(input: &str, default_port: u16) -> (String, u16) {
    if let Some(bracketed) = input.strip_prefix('[')
        && let Some((host, rest)) = bracketed.split_once(']')
    {
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (host.to_owned(), port);
    }
    match input.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => {
            (h.to_owned(), p.parse::<u16>().unwrap_or(default_port))
        }
        _ => (input.to_owned(), default_port),
    }
}

fn address_from_host_port(host: &str, port: u16) -> zurvan_common::Address {
    if let Ok(ip) = host.parse::<IpAddr>() {
        zurvan_common::Address::from_socket_addr(SocketAddr::new(ip, port))
    } else {
        zurvan_common::Address::from_domain(host.to_owned(), port)
    }
}

struct OutboundDnsDialer {
    outbounds: Arc<OutboundManager>,
    detour_tag: String,
}

impl zurvan_common::Dialer for OutboundDnsDialer {
    fn dial_tcp<'a>(
        &'a self,
        addr: &'a zurvan_common::Address,
    ) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Tcp,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                addr.clone(),
                "dns-detour",
            );
            self.outbounds
                .dial_tcp_checked(&self.detour_tag, &meta)
                .await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        addr: &'a zurvan_common::Address,
    ) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Udp,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                addr.clone(),
                "dns-detour",
            );
            let outbound = self.outbounds.get(&self.detour_tag).ok_or_else(|| {
                ZurvanError::Other(format!(
                    "DNS detour outbound '{}' not found",
                    self.detour_tag
                ))
            })?;
            outbound.dial_udp(&meta).await
        })
    }
}

#[allow(clippy::too_many_lines)]
async fn prewarm_and_collect_outbound_ips(cfg: &Config) -> Vec<IpAddr> {
    let mut targets: Vec<(String, u16)> = Vec::new();
    for ob in &cfg.outbounds {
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
            | OutboundSettings::AnyTls {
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
            | OutboundSettings::ShadowTls {
                server,
                server_port,
                ..
            }
            | OutboundSettings::Ssh {
                server,
                server_port,
                ..
            }
            | OutboundSettings::WireGuard {
                server,
                server_port,
                ..
            } => {
                if !server.is_empty() {
                    targets.push((server.clone(), *server_port));
                }
            }
            OutboundSettings::DnsTunnel { resolvers, .. } => {
                for r in resolvers {
                    let (host, port) = parse_host_port_default(r, 53);
                    if !host.is_empty() {
                        targets.push((host, port));
                    }
                }
            }
            OutboundSettings::Masque {
                server,
                server_port,
                ..
            }
            | OutboundSettings::Naive {
                server,
                server_port,
                ..
            }
            | OutboundSettings::Hysteria1 {
                server,
                server_port,
                ..
            }
            | OutboundSettings::Mieru {
                server,
                server_port,
                ..
            }
            | OutboundSettings::OpenVpn {
                server,
                server_port,
                ..
            }
            | OutboundSettings::OpenConnect {
                server,
                server_port,
                ..
            } => {
                if server.parse::<IpAddr>().is_err() && !server.is_empty() {
                    targets.push((server.clone(), *server_port));
                }
            }
            OutboundSettings::Direct { .. }
            | OutboundSettings::Block { .. }
            | OutboundSettings::Selector { .. }
            | OutboundSettings::UrlTest { .. }
            | OutboundSettings::Fallback { .. }
            | OutboundSettings::LoadBalance { .. }
            | OutboundSettings::Tailscale { .. }
            | OutboundSettings::Tor { .. } => {}
        }
    }

    let mut join_set = tokio::task::JoinSet::new();
    let timeout = Duration::from_secs(4);
    for (host, port) in targets {
        join_set.spawn(async move { zurvan_net::resolve_host_cached(&host, port, timeout).await });
    }

    let mut ips: Vec<IpAddr> = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Ok(addrs)) = res {
            for sock in addrs {
                let ip = sock.ip();
                if !ip.is_loopback() && !ip.is_unspecified() && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

fn resolve_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    use std::net::ToSocketAddrs as _;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs().ok()?.next()
}

#[allow(clippy::too_many_lines)]
fn build_dns_engine_from_config(
    cfg: &Config,
    fakeip: Option<Arc<FakeIpPool>>,
    outbounds: &Arc<OutboundManager>,
    ts_dns_resolver: Option<&zurvan_dns::TailscaleDnsResolver>,
) -> Option<Arc<DnsEngine>> {
    let has_tun = cfg
        .inbounds
        .iter()
        .any(|ib| matches!(ib.settings, InboundSettings::Tun { .. }));
    let has_tproxy = cfg
        .inbounds
        .iter()
        .any(|ib| matches!(ib.settings, InboundSettings::Tproxy { .. }));
    let Some(dns_cfg) = cfg.dns.as_ref().filter(|d| !d.servers.is_empty()) else {
        if !has_tun && !has_tproxy {
            return None;
        }
        let mut builder = DnsEngineBuilder::new();
        let timeout = Duration::from_secs(5);
        let direct_dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(
            zurvan_net::HappyEyeballsDialer::new(zurvan_net::HappyEyeballsConfig::default()),
        );
        let proxy_tag = cfg
            .route
            .final_outbound
            .as_deref()
            .filter(|t| *t != "direct" && *t != "block" && outbounds.get(t).is_some())
            .map(ToOwned::to_owned)
            .or_else(|| {
                cfg.outbounds
                    .iter()
                    .find(|ob| {
                        !matches!(
                            ob.settings,
                            OutboundSettings::Direct { .. } | OutboundSettings::Block { .. }
                        )
                    })
                    .map(|ob| ob.tag.clone())
            });
        let dialer: Arc<dyn zurvan_common::Dialer> = match proxy_tag {
            Some(detour_tag) => Arc::new(OutboundDnsDialer {
                outbounds: Arc::clone(outbounds),
                detour_tag,
            }),
            None => direct_dialer,
        };
        if let Some(pool) = fakeip.as_ref() {
            builder = builder.add_upstream(Arc::new(FakeIpUpstream::new(
                "default-fakeip".to_owned(),
                Arc::clone(pool),
            )));
            builder = builder.final_server("default-fakeip".to_owned());
            builder = builder.fakeip_pool(Arc::clone(pool));
        } else {
            builder = builder.add_upstream(Arc::new(TcpUpstream::new(
                "default-cf".to_owned(),
                zurvan_common::Address::from_socket_addr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    53,
                )),
                Arc::clone(&dialer),
                timeout,
            )));
            builder = builder.add_upstream(Arc::new(TcpUpstream::new(
                "default-google".to_owned(),
                zurvan_common::Address::from_socket_addr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    53,
                )),
                dialer,
                timeout,
            )));
            builder = builder.final_server("default-cf".to_owned());
        }
        let default_strategy = if has_tproxy && !has_tun {
            zurvan_net::DomainStrategy::Ipv4Only
        } else {
            zurvan_net::DomainStrategy::PreferIpv4
        };
        builder = builder.strategy(default_strategy);
        return match builder.build() {
            Ok(engine) => Some(engine),
            Err(err) => {
                warn!(error = %err, "failed to build default DNS engine");
                None
            }
        };
    };
    let mut builder = DnsEngineBuilder::new();
    let timeout = Duration::from_secs(5);
    let direct_dialer: Arc<dyn zurvan_common::Dialer> = Arc::new(
        zurvan_net::HappyEyeballsDialer::new(zurvan_net::HappyEyeballsConfig::default()),
    );
    let mut configured_ecs: Option<IpNet> = None;

    for srv in &dns_cfg.servers {
        let addr_str = srv.address.trim();
        let dialer: Arc<dyn zurvan_common::Dialer> = if let Some(detour) = &srv.detour {
            Arc::new(OutboundDnsDialer {
                outbounds: Arc::clone(outbounds),
                detour_tag: detour.clone(),
            })
        } else {
            Arc::clone(&direct_dialer)
        };
        if let Some(ecs) = srv.client_subnet {
            if let Some(existing) = configured_ecs
                && existing != ecs
            {
                warn!(
                    tag = %srv.tag,
                    ecs = %ecs,
                    previous = %existing,
                    "multiple DNS client_subnet values configured; applying latest"
                );
            }
            configured_ecs = Some(ecs);
        }

        let upstream: Arc<dyn DnsUpstream> = if addr_str.eq_ignore_ascii_case("fakeip") {
            let Some(pool) = fakeip.as_ref() else {
                continue;
            };
            Arc::new(FakeIpUpstream::new(srv.tag.clone(), Arc::clone(pool)))
        } else if addr_str.eq_ignore_ascii_case("local") || addr_str.eq_ignore_ascii_case("system")
        {
            Arc::new(SystemUpstream::new(srv.tag.clone()))
        } else if addr_str.eq_ignore_ascii_case("hosts") {
            Arc::new(zurvan_dns::HostsUpstream::from_system_hosts(
                srv.tag.clone(),
            ))
        } else if addr_str.eq_ignore_ascii_case("tailscale") {
            let resolver = if let Some(r) = ts_dns_resolver.cloned() {
                r
            } else {
                warn!(
                    tag = %srv.tag,
                    "Tailscale DNS upstream configured without any Tailscale outbound"
                );
                zurvan_dns::TailscaleDnsResolver::new()
            };
            Arc::new(zurvan_dns::TailscaleDnsUpstream::new(
                srv.tag.clone(),
                resolver,
            ))
        } else if let Some(rest) = addr_str.strip_prefix("rcode://") {
            let code = match rest.trim().to_ascii_lowercase().as_str() {
                "success" | "noerror" | "0" => 0,
                "formerr" | "1" => 1,
                "servfail" | "2" => 2,
                "refused" | "5" => 5,
                _ => 3,
            };
            Arc::new(zurvan_dns::RcodeUpstream::new(srv.tag.clone(), code))
        } else if let Some(rest) = addr_str.strip_prefix("dhcp://") {
            let iface =
                (!rest.is_empty() && !rest.eq_ignore_ascii_case("auto")).then(|| rest.to_owned());
            Arc::new(zurvan_dns::DhcpUpstream::new(
                srv.tag.clone(),
                iface,
                timeout,
            ))
        } else if let Some(rest) = addr_str.strip_prefix("https://") {
            let (host_port, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/dns-query"),
            };
            let (host, port) = parse_host_port_default(host_port, 443);
            let target = address_from_host_port(&host, port);
            Arc::new(DoHUpstream::new_tls(
                srv.tag.clone(),
                host,
                path.to_owned(),
                target,
                dialer,
                timeout,
            ))
        } else if let Some(rest) = addr_str.strip_prefix("h3://") {
            let (host_port, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/dns-query"),
            };
            let (host, port) = parse_host_port_default(host_port, 443);
            let target = address_from_host_port(&host, port);
            let direct_sock = if srv.detour.is_none() {
                host.parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, port))
            } else {
                None
            };
            Arc::new(DoH3Upstream::new(
                srv.tag.clone(),
                host,
                path.to_owned(),
                target,
                direct_sock,
                dialer,
                timeout,
            ))
        } else if let Some(rest) = addr_str.strip_prefix("tls://") {
            let (host, port) = parse_host_port_default(rest, 853);
            let target = address_from_host_port(&host, port);
            match DoTUpstream::new(srv.tag.clone(), host, target, dialer, timeout) {
                Ok(dot) => Arc::new(dot),
                Err(err) => {
                    warn!(tag = %srv.tag, error = %err, "failed to build DoT upstream");
                    continue;
                }
            }
        } else if let Some(rest) = addr_str.strip_prefix("quic://") {
            if srv.detour.is_some() {
                warn!(
                    tag = %srv.tag,
                    "DoQ (quic://) DNS upstream does not support proxy detour; skipping to prevent DNS leak"
                );
                continue;
            }
            let (host, port) = parse_host_port_default(rest, 853);
            let Some(sock) = resolve_socket_addr(&host, port) else {
                warn!(tag = %srv.tag, host = %host, port, "failed to resolve DoQ upstream address; skipping");
                continue;
            };
            Arc::new(DoQUpstream::new(srv.tag.clone(), host, sock, timeout))
        } else if let Some(tcp_rest) = addr_str.strip_prefix("tcp://") {
            let (host, port) = parse_host_port_default(tcp_rest, 53);
            let target = address_from_host_port(&host, port);
            Arc::new(TcpUpstream::new(srv.tag.clone(), target, dialer, timeout))
        } else {
            let clean = addr_str.strip_prefix("udp://").unwrap_or(addr_str);
            let (host, port) = parse_host_port_default(clean, 53);
            if srv.detour.is_some() {
                let target = address_from_host_port(&host, port);
                Arc::new(TcpUpstream::new(srv.tag.clone(), target, dialer, timeout))
            } else {
                let Some(sock) = resolve_socket_addr(&host, port) else {
                    warn!(tag = %srv.tag, address = %clean, "failed to resolve UDP DNS upstream address; skipping");
                    continue;
                };
                Arc::new(UdpUpstream::new(srv.tag.clone(), sock, timeout))
            }
        };
        builder = builder.add_upstream(upstream);
    }

    for rule in &dns_cfg.rules {
        if !rule.rule_set.is_empty() {
            warn!(
                server = %rule.server,
                rule_sets = ?rule.rule_set,
                "DNS rule_set matching is not yet supported by DnsRouteRule"
            );
        }
        builder = builder.add_rule(DnsRouteRule {
            exact_domains: rule.domain.clone(),
            domain_suffixes: rule.domain_suffix.clone(),
            server_tag: rule.server.clone(),
            disable_cache: rule.disable_cache,
        });
    }
    if dns_cfg.cache_capacity > 0 {
        builder = builder.cache_config(zurvan_dns::DnsCacheConfig {
            max_capacity: u64::try_from(dns_cfg.cache_capacity).unwrap_or(u64::MAX),
            ..zurvan_dns::DnsCacheConfig::default()
        });
    }
    if let Some(ecs) = configured_ecs {
        builder = builder.client_subnet(ecs);
    }
    if let Some(final_srv) = &dns_cfg.final_server {
        builder = builder.final_server(final_srv.clone());
    }
    if let Some(pool) = fakeip {
        builder = builder.fakeip_pool(pool);
    }
    let strategy = match dns_cfg.strategy {
        zurvan_config::DomainStrategy::PreferIpv4 => zurvan_net::DomainStrategy::PreferIpv4,
        zurvan_config::DomainStrategy::PreferIpv6 => zurvan_net::DomainStrategy::PreferIpv6,
        zurvan_config::DomainStrategy::Ipv4Only => zurvan_net::DomainStrategy::Ipv4Only,
        zurvan_config::DomainStrategy::Ipv6Only => zurvan_net::DomainStrategy::Ipv6Only,
        zurvan_config::DomainStrategy::AsIs => zurvan_net::DomainStrategy::AsIs,
    };
    builder = builder.strategy(strategy);
    match builder.build() {
        Ok(engine) => Some(engine),
        Err(err) => {
            warn!(error = %err, "failed to build DNS engine");
            None
        }
    }
}

pub fn init_console_utf8() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
        const CP_UTF8: u32 = 65001;

        #[allow(unsafe_code)]
        unsafe {
            let _ = SetConsoleOutputCP(CP_UTF8);
            let _ = SetConsoleCP(CP_UTF8);
        }
    }
}

#[cfg(unix)]
pub async fn wait_for_signal() -> Result<SignalEvent> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sighup = signal(SignalKind::hangup()).map_err(ZurvanError::Io)?;
    let mut sigterm = signal(SignalKind::terminate()).map_err(ZurvanError::Io)?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(ZurvanError::Io)?;

    tokio::select! {
        _ = sighup.recv() => Ok(SignalEvent::Reload),
        _ = sigterm.recv() => Ok(SignalEvent::Shutdown),
        _ = sigint.recv() => Ok(SignalEvent::Shutdown),
    }
}

#[cfg(windows)]
pub async fn wait_for_signal() -> Result<SignalEvent> {
    use std::sync::OnceLock;
    use tokio::sync::Notify;
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    static WIN_SHUTDOWN_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();
    static HANDLER_REGISTERED: OnceLock<()> = OnceLock::new();

    #[allow(unsafe_code)]
    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT => {
                if let Some(notify) = WIN_SHUTDOWN_NOTIFY.get() {
                    notify.notify_waiters();
                }

                if matches!(
                    ctrl_type,
                    CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
                ) {
                    std::thread::sleep(Duration::from_millis(600));
                }
                1
            }
            _ => 0,
        }
    }

    let notify = Arc::clone(WIN_SHUTDOWN_NOTIFY.get_or_init(|| Arc::new(Notify::new())));
    HANDLER_REGISTERED.get_or_init(|| {
        #[allow(unsafe_code)]
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }
    });

    tokio::select! {
        () = notify.notified() => Ok(SignalEvent::Shutdown),
        res = tokio::signal::ctrl_c() => {
            res.map_err(ZurvanError::Io)?;
            Ok(SignalEvent::Shutdown)
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub async fn wait_for_signal() -> Result<SignalEvent> {
    tokio::signal::ctrl_c().await.map_err(ZurvanError::Io)?;
    Ok(SignalEvent::Shutdown)
}

struct BalancerOutbound {
    tag: String,
    members: Vec<String>,
    balancer: Arc<crate::BalancerGroup>,
    mgr: Arc<OutboundManager>,
    observatory_statuses: Arc<dashmap::DashMap<String, crate::observatory::ObservatoryNodeStatus>>,
}

impl std::fmt::Debug for BalancerOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BalancerOutbound")
            .field("tag", &self.tag)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

impl BalancerOutbound {
    fn pick_member(&self) -> Result<String> {
        let now = Instant::now();
        let nodes: Vec<crate::NodeHealth> = self
            .members
            .iter()
            .map(|t| {
                let breaker = self.mgr.breaker(t);
                let obs = self.observatory_statuses.get(t);
                let breaker_state = breaker.as_ref().map(|b| b.state());
                let breaker_alive = breaker.as_ref().is_none_or(|b| b.allow_request(now));
                let obs_alive = obs.as_ref().is_none_or(|o| o.alive);
                let alive = breaker_alive && obs_alive;
                let rtt = obs
                    .as_ref()
                    .and_then(|o| o.rtt_ms.map(Duration::from_millis))
                    .or_else(|| {
                        breaker
                            .as_ref()
                            .and_then(|b| b.ewma_latency_us().map(Duration::from_micros))
                    })
                    .unwrap_or_else(|| Duration::from_millis(50));
                let error_rate = if !alive {
                    1.0
                } else if breaker_state == Some(crate::outbound::CircuitState::HalfOpen) {
                    0.5
                } else {
                    0.0
                };
                crate::NodeHealth {
                    tag: t.clone(),
                    rtt,
                    error_rate,
                    alive,
                }
            })
            .collect();
        self.balancer
            .select(&nodes)
            .or_else(|| self.members.first().cloned())
            .ok_or_else(|| ZurvanError::Other(format!("balancer '{}' has no members", self.tag)))
    }
}

impl zurvan_common::Outbound for BalancerOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let target = self.pick_member()?;
            self.mgr.dial_tcp_checked(&target, meta).await
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let target = self.pick_member()?;
            let ob = self.mgr.get(&target).ok_or_else(|| {
                ZurvanError::Other(format!("balancer target '{target}' not found"))
            })?;
            ob.dial_udp(meta).await
        })
    }
}

fn build_relay_config(cfg: &Config) -> RelayConfig {
    let mut relay = RelayConfig {
        idle_timeout: Duration::from_secs(cfg.experimental.idle_timeout_secs.max(1)),
        half_close_timeout: Duration::from_secs(cfg.experimental.half_close_timeout_secs.max(1)),
        allow_fast_path: cfg.experimental.splice,
        ..RelayConfig::default()
    };
    if let Some(level0) = cfg.policy.as_ref().and_then(|p| p.levels.get(&0)) {
        if let Some(idle) = level0.conn_idle_secs {
            relay.idle_timeout = Duration::from_secs(idle.max(1));
        }
        match (level0.uplink_only_secs, level0.downlink_only_secs) {
            (Some(u), Some(d)) => {
                if u != d {
                    debug!(
                        uplink_only_secs = u,
                        downlink_only_secs = d,
                        "RelayConfig uses a single half_close_timeout; using the larger value"
                    );
                }
                relay.half_close_timeout = Duration::from_secs(u.max(d).max(1));
            }
            (Some(u), None) => {
                relay.half_close_timeout = Duration::from_secs(u.max(1));
            }
            (None, Some(d)) => {
                relay.half_close_timeout = Duration::from_secs(d.max(1));
            }
            (None, None) => {}
        }
    }
    relay
}

struct ReversePortalOutbound {
    tag: String,
    portal: Arc<zurvan_proto::ReversePortal>,
}

impl std::fmt::Debug for ReversePortalOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReversePortalOutbound")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

impl zurvan_common::Outbound for ReversePortalOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move { self.portal.pop_bridge_stream(Duration::from_secs(10)).await })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "reverse portal outbound does not support UDP".into(),
            ))
        })
    }
}

fn build_reverse_portals(
    cfg: &Config,
    outbounds: &Arc<OutboundManager>,
) -> BTreeMap<String, Arc<zurvan_proto::ReversePortal>> {
    let mut map = BTreeMap::new();
    let Some(rev) = &cfg.reverse else {
        return map;
    };
    for p in &rev.portals {
        let portal = Arc::new(zurvan_proto::ReversePortal::new(
            zurvan_proto::ReversePortalConfig {
                tag: p.tag.clone(),
                domain: p.domain.clone(),
            },
        ));
        let ob: Arc<dyn zurvan_common::Outbound> = Arc::new(ReversePortalOutbound {
            tag: p.tag.clone(),
            portal: Arc::clone(&portal),
        });
        outbounds.register_shared(ob, None);
        map.insert(p.domain.clone(), portal);
    }
    map
}

fn spawn_derp_services(cfg: &Config, cancel: &CancellationToken) {
    for svc in &cfg.services {
        if let zurvan_config::ServiceConfig::Derp {
            tag,
            listen,
            listen_port,
            stun_port,
            tls,
        } = svc
        {
            let Ok(ip) = listen.parse::<std::net::IpAddr>() else {
                warn!(tag = %tag, listen = %listen, "invalid DERP service listen IP");
                continue;
            };
            let bind_addr = std::net::SocketAddr::new(ip, *listen_port);
            let key = *zurvan_crypto::X25519Keypair::generate()
                .secret_key()
                .as_bytes();
            let cert_pem = match tls.as_ref().and_then(|t| t.certificate_path.as_ref()) {
                Some(p) => match std::fs::read(p) {
                    Ok(bytes) => Some(bytes),
                    Err(err) => {
                        warn!(tag = %tag, path = %p.display(), error = %err, "failed to read DERP TLS certificate");
                        None
                    }
                },
                None => None,
            };
            let key_pem = match tls.as_ref().and_then(|t| t.key_path.as_ref()) {
                Some(p) => match std::fs::read(p) {
                    Ok(bytes) => Some(bytes),
                    Err(err) => {
                        warn!(tag = %tag, path = %p.display(), error = %err, "failed to read DERP TLS private key");
                        None
                    }
                },
                None => None,
            };
            let server = Arc::new(zurvan_proto::DerpServer::new(
                zurvan_proto::DerpServerConfig {
                    tag: tag.clone(),
                    bind_addr,
                    stun_port: *stun_port,
                    server_private_key: key,
                    cert_pem,
                    key_pem,
                },
            ));
            let tok = cancel.clone();
            tokio::spawn(async move {
                if let Err(err) = server.run(tok).await {
                    warn!(error = %err, "DERP service stopped");
                }
            });
        }
    }
}

fn spawn_reverse_bridges(
    cfg: &Config,
    snap: &Arc<ArcSwap<CoreSnapshot>>,
    tracker: &Arc<ConnectionTracker>,
    root_cancel: &RootCancellation,
    cancel: &CancellationToken,
) {
    let Some(rev) = &cfg.reverse else {
        return;
    };
    for b in &rev.bridges {
        let domain = b.domain.clone();
        let tag = b.tag.clone();
        let cur_init = snap.load_full();
        let init_ctx = RouteContext {
            inbound_tag: &tag,
            network: zurvan_common::Network::Tcp,
            protocol: None,
            domain: Some(&domain),
            dest_ip: None,
            dest_port: 443,
            source_ip: None,
            source_port: None,
            user_id: None,
            process_name: None,
            process_uid: None,
            wifi_ssid: None,
            wifi_bssid: None,
        };
        let portal_outbound_tag = cur_init.router.route(&init_ctx).outbound.to_string();
        let target_inbound_tag = cfg
            .inbounds
            .iter()
            .find(|ib| ib.tag == tag)
            .or_else(|| {
                cfg.inbounds
                    .iter()
                    .find(|ib| !matches!(ib.settings, InboundSettings::Tun { .. }))
            })
            .map(|ib| ib.tag.clone())
            .unwrap_or_default();
        let snap_ref = Arc::clone(snap);
        let tracker_ref = Arc::clone(tracker);
        let root_ref = root_cancel.clone();
        let tok = cancel.clone();
        tokio::spawn(async move {
            let bridge_cfg = zurvan_proto::ReverseBridgeConfig {
                tag: tag.clone(),
                domain: domain.clone(),
                portal_outbound_tag,
                target_inbound_tag: target_inbound_tag.clone(),
                reconnect_interval: Duration::from_secs(2),
            };
            zurvan_proto::run_reverse_bridge_loop(bridge_cfg, tok.clone(), move |dom| {
                let s = Arc::clone(&snap_ref);
                let tr = Arc::clone(&tracker_ref);
                let rc = root_ref.clone();
                let btag = tag.clone();
                let target_ib_tag = target_inbound_tag.clone();
                let loop_cancel = tok.clone();
                async move {
                    let cur = s.load_full();
                    let ctx = RouteContext {
                        inbound_tag: &btag,
                        network: zurvan_common::Network::Tcp,
                        protocol: None,
                        domain: Some(&dom),
                        dest_ip: None,
                        dest_port: 443,
                        source_ip: None,
                        source_port: None,
                        user_id: None,
                        process_name: None,
                        process_uid: None,
                        wifi_ssid: None,
                        wifi_bssid: None,
                    };
                    let portal_decision = cur.router.route(&ctx);
                    let portal_meta = SessionMeta::new(
                        zurvan_common::Network::Tcp,
                        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                        zurvan_common::Address {
                            host: Host::Domain(dom.clone()),
                            port: 443,
                        },
                        btag.as_str(),
                    );
                    let mut portal_stream = cur
                        .outbounds
                        .dial_tcp_checked(&portal_decision.outbound, &portal_meta)
                        .await?;
                    zurvan_proto::write_reverse_handshake(&mut portal_stream, &dom).await?;

                    let target_local_addr = cur
                        .config
                        .inbounds
                        .iter()
                        .find(|ib| !target_ib_tag.is_empty() && ib.tag == target_ib_tag)
                        .and_then(|ib| {
                            if matches!(ib.settings, InboundSettings::Tun { .. }) {
                                return None;
                            }
                            let ip: IpAddr = ib.listen.parse().ok()?;
                            let connect_ip = if ip.is_unspecified() {
                                if ip.is_ipv6() {
                                    IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                                } else {
                                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                                }
                            } else {
                                ip
                            };
                            (ib.listen_port > 0)
                                .then_some(SocketAddr::new(connect_ip, ib.listen_port))
                        });

                    let mut target_stream: BoxedStream = if let Some(addr) = target_local_addr {
                        let tcp = tokio::net::TcpStream::connect(addr)
                            .await
                            .map_err(ZurvanError::Io)?;
                        Box::new(tcp)
                    } else {
                        let target_ctx = RouteContext {
                            inbound_tag: if target_ib_tag.is_empty() {
                                &btag
                            } else {
                                &target_ib_tag
                            },
                            network: zurvan_common::Network::Tcp,
                            protocol: None,
                            domain: Some(&dom),
                            dest_ip: None,
                            dest_port: 443,
                            source_ip: None,
                            source_port: None,
                            user_id: None,
                            process_name: None,
                            process_uid: None,
                            wifi_ssid: None,
                            wifi_bssid: None,
                        };
                        let target_decision = cur.router.route(&target_ctx);
                        if target_decision.outbound == portal_decision.outbound {
                            return Err(ZurvanError::Other(format!(
                                "reverse bridge '{btag}' has no distinct target inbound or outbound"
                            )));
                        }
                        cur.outbounds
                            .dial_tcp_checked(&target_decision.outbound, &portal_meta)
                            .await?
                    };

                    let svc = rc.child_service(btag.as_str());
                    let conn_cancel = svc.child_connection(portal_meta.id);
                    let guard = tr.try_register(portal_meta, conn_cancel)?;
                    let relay_res = copy_bidirectional_with_hook(
                        &mut portal_stream,
                        &mut target_stream,
                        &guard.counters(),
                        &loop_cancel,
                        cur.relay_config,
                        &zurvan_net::LinuxSpliceFastPath::default(),
                    )
                    .await;
                    match relay_res {
                        Ok(_)
                        | Err(
                            ZurvanError::Timeout {
                                operation: "half-close" | "idle relay",
                                ..
                            }
                            | ZurvanError::Cancelled,
                        ) => Ok(()),
                        Err(err) => Err(err),
                    }
                }
            })
            .await;
        });
    }
}

#[cfg(test)]
mod missing_ruleset_tests {
    use super::*;

    #[test]
    fn skips_rule_when_referenced_ruleset_failed_to_load() {
        let rule = RouteRuleConfig {
            rule_set: vec!["iran-security".to_owned()],
            outbound: "block".to_owned(),
            ..RouteRuleConfig::default()
        };
        let loaded: BTreeMap<String, Arc<MmapRuleSet>> = BTreeMap::new();
        assert!(
            compile_rule_spec(&rule, &loaded).is_none(),
            "rule referencing missing rule-set must not degrade to match-all"
        );
    }

    #[test]
    fn dns_tunnel_loopback_target_bypasses_private_block_and_disables_sniff() {
        let toml_src = r#"
[[inbounds]]
tag = "dns-tunnel-dnstt"
type = "dns-tunnel"
listen = "127.0.0.1"
listen_port = 25301
sniff = true
sniff_override_destination = true
protocol = "dnstt"
domain = "t.example.com"
target_addr = "127.0.0.34:443"

[[inbounds]]
tag = "regular-socks"
type = "socks"
listen = "127.0.0.1"
listen_port = 10808
sniff = true

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"

[route]
final = "direct"

[[route.rules]]
ip_cidr = ["127.0.0.0/8"]
outbound = "block"
"#;
        let cfg = zurvan_config::parse_from_str(toml_src, zurvan_config::ConfigFormat::Toml)
            .expect("valid config");
        let sniff_map = build_inbound_sniff_map(&cfg);
        assert_eq!(sniff_map.get("dns-tunnel-dnstt"), Some(&(false, false)));
        assert_eq!(sniff_map.get("regular-socks"), Some(&(true, false)));

        let router = build_router_from_config(&cfg).expect("router");
        let loopback_ip: std::net::IpAddr = "127.0.0.34".parse().unwrap();

        let dns_ctx = RouteContext {
            inbound_tag: "dns-tunnel-dnstt",
            network: zurvan_common::Network::Tcp,
            protocol: Some("dns-tunnel"),
            domain: None,
            dest_ip: Some(loopback_ip),
            dest_port: 443,
            source_ip: None,
            source_port: None,
            user_id: None,
            process_name: None,
            process_uid: None,
            wifi_ssid: None,
            wifi_bssid: None,
        };
        assert_eq!(router.route(&dns_ctx).outbound.as_ref(), "direct");

        // Regular inbounds remain blocked from reaching 127.0.0.34:443 (anti-SSRF preserved).
        let socks_ctx = RouteContext {
            inbound_tag: "regular-socks",
            ..dns_ctx
        };
        assert_eq!(router.route(&socks_ctx).outbound.as_ref(), "block");
    }
}
