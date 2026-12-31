pub mod control;
pub mod derp;
pub mod disco;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Host, Inbound, Network, Outbound,
    PacketConn, Result, SessionMeta, ZurvanError,
};
use zurvan_tun::{TunNetStack, TunStackConfig, TunUdpSession};

use crate::inbound::SessionHandler;
use crate::wireguard::{
    WG_TYPE_HANDSHAKE_INIT, WG_TYPE_TRANSPORT_DATA, WgHandshakeResponder, WgPacketTransport,
    WgTransportSession, WireGuardOutbound, WireGuardOutboundConfig, WireGuardPeerConfig,
};

pub use control::{
    DEFAULT_CONTROL_URL, DerpMap, DerpNode, DerpRegion, MagicDnsConfig, MapRequest, NetMap,
    RegisterOutcome, RegisterRequest, TS2021_MSG_HANDSHAKE_INIT, TS2021_MSG_HANDSHAKE_RESP,
    TS2021_MSG_TRANSPORT, TS2021_PROTOCOL_VERSION, TailscaleControlConfig, TailscaleNodeState,
    TailscalePeer, Ts2021NoiseStream, decode_ts2021_frame, encode_ts2021_frame,
    fetch_control_public_key, fetch_control_public_key_with_dialer, format_ts_key,
    parse_control_url, parse_map_response_json, parse_register_response_json, parse_ts_key,
    sync_control_plane_once, sync_control_plane_once_with_dialer,
};
pub use derp::{
    DERP_FRAME_CLIENT_INFO, DERP_FRAME_KEEP_ALIVE, DERP_FRAME_NOTE_PREFERRED, DERP_FRAME_PEER_GONE,
    DERP_FRAME_PEER_PRESENT, DERP_FRAME_PING, DERP_FRAME_PONG, DERP_FRAME_RECV_PACKET,
    DERP_FRAME_SEND_PACKET, DERP_FRAME_SERVER_INFO, DERP_FRAME_SERVER_KEY, DERP_MAGIC, DerpClient,
    DerpFrame, DerpServer, DerpServerConfig, build_derp_upgrade_request,
    build_stun_binding_response, decode_derp_frame, encode_derp_frame, nacl_box_open,
    nacl_box_seal, read_derp_frame, write_derp_frame,
};
pub use disco::{
    DISCO_MAGIC, DISCO_TYPE_CALL_ME_MAYBE, DISCO_TYPE_PING, DISCO_TYPE_PONG, DiscoEndpointTable,
    DiscoMessage, PeerEndpointState, decode_disco_message, encode_disco_message, is_disco_packet,
};

#[derive(Debug, Clone)]
pub struct TailscaleInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
    pub accept_routes: bool,
}

impl Default for TailscaleInboundConfig {
    fn default() -> Self {
        Self {
            tag: "tailscale-in".to_owned(),
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 41641),
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan-exit".to_owned(),
            state_dir: None,
            ephemeral: false,
            advertise_exit_node: true,
            advertise_routes: Vec::new(),
            accept_routes: false,
        }
    }
}

struct TsUdpPacketConn {
    peer: SocketAddr,
    target: Address,
    session: Mutex<TunUdpSession>,
}

impl PacketConn for TsUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut guard = self.session.lock().await;
            let Some(pkt) = guard.recv().await else {
                return Err(ZurvanError::Closed("tailscale UDP session closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.target.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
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

pub struct TailscaleInbound {
    config: TailscaleInboundConfig,
    state: TailscaleNodeState,
    netmap: Arc<RwLock<NetMap>>,
    disco: Arc<RwLock<DiscoEndpointTable>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TailscaleInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .field("control_url", &self.config.control_url)
            .field("advertise_exit_node", &self.config.advertise_exit_node)
            .finish_non_exhaustive()
    }
}

impl TailscaleInbound {
    pub fn new(config: TailscaleInboundConfig, handler: Arc<dyn SessionHandler>) -> Result<Self> {
        let state = TailscaleNodeState::load_or_generate(config.state_dir.as_deref())?;
        let initial_map = NetMap {
            self_node_key: state.node_public_key(),
            ..NetMap::default()
        };
        Ok(Self {
            config,
            state,
            netmap: Arc::new(RwLock::new(initial_map)),
            disco: Arc::new(RwLock::new(DiscoEndpointTable::new())),
            handler,
        })
    }

    pub const fn node_state(&self) -> &TailscaleNodeState {
        &self.state
    }

    pub fn update_netmap(&self, netmap: NetMap) {
        if let Ok(mut d) = self.disco.write() {
            for peer in &netmap.peers {
                d.upsert_peer(
                    peer.node_key,
                    peer.home_derp,
                    peer.endpoints.first().copied(),
                );
            }
        }
        if let Ok(mut guard) = self.netmap.write() {
            *guard = netmap;
        }
    }

    pub fn control_config(&self) -> TailscaleControlConfig {
        TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: self.config.advertise_exit_node,
            advertise_routes: self.config.advertise_routes.clone(),
        }
    }
}

fn extract_ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

fn extract_ip_src(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

impl Inbound for TailscaleInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let sock = Arc::new(UdpSocket::bind(self.config.bind_addr).await?);
            let local_addr = sock.local_addr()?;
            info!(
                tag = %self.config.tag,
                addr = %local_addr,
                control_url = %self.config.control_url,
                exit_node = self.config.advertise_exit_node,
                node_key = %format_ts_key("nodekey:", &self.state.node_public_key()),
                "Tailscale inbound listening"
            );

            let ctrl_cfg = self.control_config();
            let ctrl_state = self.state.clone();
            let ctrl_netmap = Arc::clone(&self.netmap);
            let ctrl_disco = Arc::clone(&self.disco);
            let ctrl_cancel = cancel.child_token();
            let advertised_ep = if local_addr.ip().is_unspecified() {
                Vec::new()
            } else {
                vec![local_addr.to_string()]
            };
            let ctrl_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        () = ctrl_cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            match sync_control_plane_once(
                                &ctrl_cfg,
                                &ctrl_state,
                                advertised_ep.clone(),
                                Duration::from_secs(15),
                            ).await {
                                Ok(nm) => {
                                    info!(
                                        addrs = ?nm.self_addresses,
                                        peers = nm.peers.len(),
                                        "Tailscale inbound synced NetMap from control plane"
                                    );
                                    if let Ok(mut d) = ctrl_disco.write() {
                                        for peer in &nm.peers {
                                            d.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.first().copied());
                                        }
                                    }
                                    if let Ok(mut g) = ctrl_netmap.write() {
                                        *g = nm;
                                    }
                                }
                                Err(err) => {
                                    warn!(error = %err, "Tailscale inbound control plane sync failed");
                                }
                            }
                        }
                    }
                }
            });

            let (stack, mut channels) = TunNetStack::new(TunStackConfig {
                tcp_mss: 1200,
                ..TunStackConfig::default()
            });
            let stack = Arc::new(stack);
            let sessions: Arc<Mutex<HashMap<u32, (SocketAddr, [u8; 32], WgTransportSession)>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let ip_to_session: Arc<Mutex<HashMap<IpAddr, u32>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let key_to_session: Arc<Mutex<HashMap<[u8; 32], u32>>> =
                Arc::new(Mutex::new(HashMap::new()));

            let egress_sock = Arc::clone(&sock);
            let egress_sessions = Arc::clone(&sessions);
            let egress_ip_map = Arc::clone(&ip_to_session);
            let egress_key_map = Arc::clone(&key_to_session);
            let egress_netmap = Arc::clone(&self.netmap);
            let egress_cancel = cancel.child_token();
            let mut egress_rx = channels.egress_packets;
            let egress_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = egress_cancel.cancelled() => break,
                        maybe_pkt = egress_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break };
                            let Some(dst_ip) = extract_ip_dst(&pkt) else { continue };
                            let mut target_idx = egress_ip_map.lock().await.get(&dst_ip).copied();
                            if target_idx.is_none() {
                                let peer_key = egress_netmap
                                    .read()
                                    .ok()
                                    .and_then(|nm| nm.select_peer_for_ip(dst_ip, None).map(|p| p.node_key));
                                if let Some(pk) = peer_key {
                                    target_idx = egress_key_map.lock().await.get(&pk).copied();
                                }
                            }
                            let Some(idx) = target_idx else { continue };
                            let mut map = egress_sessions.lock().await;
                            if let Some((peer_addr, _pk, sess)) = map.get_mut(&idx)
                                && let Ok(enc) = sess.encrypt_transport_packet(&pkt)
                            {
                                let _ = egress_sock.send_to(&enc, *peer_addr).await;
                            }
                        }
                    }
                }
            });

            let mut buf = vec![0_u8; 65_535];
            let mut rto_tick = tokio::time::interval(Duration::from_millis(200));
            rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = rto_tick.tick() => {
                        let _ = stack.retransmit_expired(Instant::now(), Duration::from_millis(200));
                    }
                    maybe_tcp = channels.tcp_accept.recv() => {
                        let Some(stream) = maybe_tcp else { break };
                        let meta = SessionMeta::new(
                            Network::Tcp,
                            stream.peer_addr(),
                            Address::from_socket_addr(stream.target_addr()),
                            self.config.tag.as_str(),
                        );
                        let h = Arc::clone(&self.handler);
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = h.handle_tcp(meta, Box::new(stream), tok).await {
                                debug!(error = %err, "tailscale TCP session ended");
                            }
                        });
                    }
                    maybe_udp = channels.udp_accept.recv() => {
                        let Some(udp_sess) = maybe_udp else { break };
                        let peer = udp_sess.peer_addr();
                        let target = Address::from_socket_addr(udp_sess.target_addr());
                        let meta = SessionMeta::new(
                            Network::Udp,
                            peer,
                            target.clone(),
                            self.config.tag.as_str(),
                        );
                        let conn = TsUdpPacketConn {
                            peer,
                            target,
                            session: Mutex::new(udp_sess),
                        };
                        let h = Arc::clone(&self.handler);
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = h.handle_udp(meta, Box::new(conn), tok).await {
                                debug!(error = %err, "tailscale UDP session ended");
                            }
                        });
                    }
                    recv_res = sock.recv_from(&mut buf) => {
                        let (n, peer_addr) = match recv_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.config.tag, error = %err, "tailscale UDP recv failed");
                                continue;
                            }
                        };
                        let pkt = &buf[..n];
                        if pkt.len() < 4 {
                            continue;
                        }
                        if is_disco_packet(pkt) {
                            debug!(peer = %peer_addr, len = n, "received tailscale DISCO probe");
                            let disc_body = &pkt[DISCO_MAGIC.len() + 32..];
                            if let Ok(DiscoMessage::Ping { tx_id, .. }) = decode_disco_message(disc_body) {
                                let pong_body = encode_disco_message(&DiscoMessage::Pong {
                                    tx_id,
                                    src: peer_addr,
                                });
                                let mut pong_wire = Vec::with_capacity(DISCO_MAGIC.len() + 32 + pong_body.len());
                                pong_wire.extend_from_slice(&DISCO_MAGIC);
                                pong_wire.extend_from_slice(&self.state.disco_public_key());
                                pong_wire.extend_from_slice(&pong_body);
                                let _ = sock.send_to(&pong_wire, peer_addr).await;
                            }
                            continue;
                        }
                        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                        match msg_type {
                            WG_TYPE_HANDSHAKE_INIT => {
                                if let Ok(responder) = WgHandshakeResponder::new(
                                    self.state.node_private_key,
                                    None,
                                    [0; 3],
                                    None,
                                ) {
                                    let allow_keys: Vec<[u8; 32]> = self
                                        .netmap
                                        .read()
                                        .map(|nm| nm.peers.iter().map(|p| p.node_key).collect())
                                        .unwrap_or_default();
                                    let allow_ref = (!allow_keys.is_empty()).then_some(allow_keys.as_slice());
                                    let local_idx = rand::random::<u32>().max(1);
                                    if let Ok((resp_bytes, sess, peer_key)) =
                                        responder.handle_initiation_with_peer(pkt, local_idx, allow_ref)
                                    {
                                        let _ = sock.send_to(&resp_bytes, peer_addr).await;
                                        sessions.lock().await.insert(local_idx, (peer_addr, peer_key, sess));
                                        key_to_session.lock().await.insert(peer_key, local_idx);
                                    }
                                }
                            }
                            WG_TYPE_TRANSPORT_DATA if pkt.len() >= 16 => {
                                let rx_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                                let mut map = sessions.lock().await;
                                if let Some((stored_peer, _pk, sess)) = map.get_mut(&rx_idx) {
                                    *stored_peer = peer_addr;
                                    if let Ok(ip_pkt) = sess.decrypt_transport_packet(pkt)
                                        && !ip_pkt.is_empty()
                                    {
                                        if let Some(src_ip) = extract_ip_src(&ip_pkt) {
                                            ip_to_session.lock().await.insert(src_ip, rx_idx);
                                        }
                                        let _ = stack.ingest_packet(&ip_pkt);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            ctrl_task.abort();
            egress_task.abort();
            let _ = ctrl_task.await;
            let _ = egress_task.await;
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
pub struct TailscaleOutboundConfig {
    pub tag: String,
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub udp_timeout: Duration,
    pub derp_url: Option<String>,
    pub derp_only: bool,
}

impl Default for TailscaleOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "tailscale".to_owned(),
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan-client".to_owned(),
            state_dir: None,
            ephemeral: false,
            exit_node: None,
            exit_node_allow_lan_access: false,
            accept_routes: true,
            udp_timeout: Duration::from_secs(60),
            derp_url: None,
            derp_only: false,
        }
    }
}

#[derive(Debug)]
struct DerpWgTransport {
    client: Arc<DerpClient>,
    peer_key: [u8; 32],
    rx: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl WgPacketTransport for DerpWgTransport {
    fn send_packet<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.client.send_packet(self.peer_key, data.to_vec()).await })
    }

    fn recv_packet(&self) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or(ZurvanError::Closed("DERP peer channel closed"))
        })
    }
}

pub struct TailscaleOutbound {
    config: TailscaleOutboundConfig,
    state: TailscaleNodeState,
    netmap: Arc<RwLock<NetMap>>,
    disco: Arc<RwLock<DiscoEndpointTable>>,
    peer_outbounds: dashmap::DashMap<[u8; 32], Arc<WireGuardOutbound>>,
    derp_clients: dashmap::DashMap<String, Arc<DerpClient>>,
    dialer: Option<Arc<dyn Dialer>>,
    sync_lock: Arc<Mutex<()>>,
    last_synced: Arc<RwLock<Option<Instant>>>,
    peer_connect_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for TailscaleOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleOutbound")
            .field("tag", &self.config.tag)
            .field("control_url", &self.config.control_url)
            .field("exit_node", &self.config.exit_node)
            .field("derp_only", &self.config.derp_only)
            .finish_non_exhaustive()
    }
}

impl TailscaleOutbound {
    pub fn new(config: TailscaleOutboundConfig) -> Result<Self> {
        let state = TailscaleNodeState::load_or_generate(config.state_dir.as_deref())?;
        let initial_map = NetMap {
            self_node_key: state.node_public_key(),
            ..NetMap::default()
        };
        Ok(Self {
            config,
            state,
            netmap: Arc::new(RwLock::new(initial_map)),
            disco: Arc::new(RwLock::new(DiscoEndpointTable::new())),
            peer_outbounds: dashmap::DashMap::new(),
            derp_clients: dashmap::DashMap::new(),
            dialer: None,
            sync_lock: Arc::new(Mutex::new(())),
            last_synced: Arc::new(RwLock::new(None)),
            peer_connect_lock: Arc::new(Mutex::new(())),
        })
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    pub async fn sync_now(&self) -> Result<()> {
        let _guard = self.sync_lock.lock().await;
        let ctrl_cfg = TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        };
        let nm = sync_control_plane_once_with_dialer(
            &ctrl_cfg,
            &self.state,
            Vec::new(),
            Duration::from_secs(15),
            self.dialer.as_deref(),
        )
        .await?;
        info!(
            tag = %self.config.tag,
            addrs = ?nm.self_addresses,
            peers = nm.peers.len(),
            derp_regions = nm.derp_map.regions.len(),
            "Tailscale outbound synced NetMap from control plane"
        );
        self.update_netmap(nm);
        Ok(())
    }

    async fn ensure_synced(&self) -> Result<()> {
        let is_fresh = self.netmap.read().is_ok_and(|m| !m.peers.is_empty())
            && self
                .last_synced
                .read()
                .ok()
                .and_then(|g| *g)
                .is_none_or(|t| t.elapsed() < Duration::from_secs(300));
        if is_fresh {
            return Ok(());
        }
        let _guard = self.sync_lock.lock().await;
        let still_fresh = self.netmap.read().is_ok_and(|m| !m.peers.is_empty())
            && self
                .last_synced
                .read()
                .ok()
                .and_then(|g| *g)
                .is_none_or(|t| t.elapsed() < Duration::from_secs(300));
        if still_fresh {
            return Ok(());
        }
        let ctrl_cfg = TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        };
        let nm = sync_control_plane_once_with_dialer(
            &ctrl_cfg,
            &self.state,
            Vec::new(),
            Duration::from_secs(15),
            self.dialer.as_deref(),
        )
        .await?;
        info!(
            tag = %self.config.tag,
            addrs = ?nm.self_addresses,
            peers = nm.peers.len(),
            derp_regions = nm.derp_map.regions.len(),
            "Tailscale outbound synced NetMap from control plane"
        );
        self.update_netmap(nm);
        Ok(())
    }

    pub const fn node_state(&self) -> &TailscaleNodeState {
        &self.state
    }

    pub fn update_netmap(&self, netmap: NetMap) {
        if let Ok(mut d) = self.disco.write() {
            for peer in &netmap.peers {
                d.upsert_peer(
                    peer.node_key,
                    peer.home_derp,
                    peer.endpoints.first().copied(),
                );
            }
        }
        if let Ok(mut guard) = self.netmap.write() {
            *guard = netmap;
        }
        if let Ok(mut ts) = self.last_synced.write() {
            *ts = Some(Instant::now());
        }
    }

    pub fn resolve_magic_dns(&self, domain: &str) -> Vec<IpAddr> {
        self.netmap
            .read()
            .map(|m| m.resolve_magic_dns(domain))
            .unwrap_or_default()
    }

    async fn get_or_connect_derp(&self, derp_node: Option<&DerpNode>) -> Result<Arc<DerpClient>> {
        if let Some(ref url) = self.config.derp_url {
            if let Some(existing) = self.derp_clients.get(url) {
                return Ok(Arc::clone(existing.value()));
            }
            let client = Arc::new(
                DerpClient::connect_url(
                    url,
                    self.state.node_private_key,
                    self.dialer.as_deref(),
                    Duration::from_secs(10),
                )
                .await?,
            );
            self.derp_clients.insert(url.clone(), Arc::clone(&client));
            return Ok(client);
        }
        let node = derp_node.ok_or_else(|| {
            ZurvanError::Protocol("no DERP relay node available in Tailscale NetMap".into())
        })?;
        let key = format!(
            "region:{}:{}:{}",
            node.region_id, node.host_name, node.derp_port
        );
        if let Some(existing) = self.derp_clients.get(&key) {
            return Ok(Arc::clone(existing.value()));
        }
        let client = Arc::new(
            DerpClient::connect_node(
                node,
                self.state.node_private_key,
                self.dialer.as_deref(),
                Duration::from_secs(10),
            )
            .await?,
        );
        self.derp_clients.insert(key, Arc::clone(&client));
        Ok(client)
    }

    #[allow(clippy::too_many_lines)]
    async fn get_or_connect_peer_wg(
        &self,
        dest: &Address,
    ) -> Result<(Arc<WireGuardOutbound>, Address)> {
        let (peer, effective_dest, local_v4, derp_node) = {
            let map = self
                .netmap
                .read()
                .map_err(|_| ZurvanError::Other("tailscale netmap lock poisoned".into()))?;
            let (lookup_ip, effective_dest) = match &dest.host {
                Host::Ip(ip) => (*ip, dest.clone()),
                Host::Domain(domain) => {
                    let ips = map.resolve_magic_dns(domain);
                    if let Some(&first) = ips.first() {
                        (
                            first,
                            Address::from_socket_addr(SocketAddr::new(first, dest.port)),
                        )
                    } else {
                        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), dest.clone())
                    }
                }
            };
            let peer = map
                .select_peer_for_ip(lookup_ip, self.config.exit_node.as_deref())
                .ok_or_else(|| {
                    ZurvanError::Protocol(format!(
                        "no tailscale peer or exit_node available for {dest}"
                    ))
                })?
                .clone();
            let local_v4 = map
                .self_addresses
                .iter()
                .find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                })
                .unwrap_or(Ipv4Addr::new(100, 64, 0, 2));
            let derp_node = map.derp_map.pick_node(peer.home_derp).cloned();
            (peer, effective_dest, local_v4, derp_node)
        };

        if let Some(existing) = self.peer_outbounds.get(&peer.node_key) {
            return Ok((Arc::clone(existing.value()), effective_dest));
        }

        let _connect_guard = self.peer_connect_lock.lock().await;
        if let Some(existing) = self.peer_outbounds.get(&peer.node_key) {
            return Ok((Arc::clone(existing.value()), effective_dest));
        }

        let direct_ep = self
            .disco
            .read()
            .ok()
            .and_then(|d| d.best_direct_endpoint(&peer.node_key, Duration::from_secs(60)))
            .or_else(|| peer.endpoints.first().copied());
        let has_derp = self.config.derp_url.is_some() || derp_node.is_some();

        if !self.config.derp_only
            && let Some(endpoint) = direct_ep
        {
            let wg_cfg = WireGuardOutboundConfig {
                tag: self.config.tag.clone(),
                server: endpoint.ip().to_string(),
                server_port: endpoint.port(),
                peer: WireGuardPeerConfig {
                    private_key: zurvan_crypto::SecretKey::new(self.state.node_private_key),
                    peer_public_key: peer.node_key,
                    preshared_key: None,
                    reserved: [0; 3],
                    mtu: 1280,
                    keepalive_secs: 25,
                    amnezia: None,
                },
                local_addresses: vec![format!("{local_v4}/32")],
                connect_timeout: if has_derp {
                    Duration::from_secs(4)
                } else {
                    Duration::from_secs(10)
                },
            };
            let wg = Arc::new(WireGuardOutbound::new(wg_cfg)?);
            if !has_derp {
                self.peer_outbounds.insert(peer.node_key, Arc::clone(&wg));
                return Ok((wg, effective_dest));
            }
            match wg.ensure_handshake().await {
                Ok(()) => {
                    self.peer_outbounds.insert(peer.node_key, Arc::clone(&wg));
                    return Ok((wg, effective_dest));
                }
                Err(err) => {
                    warn!(
                        peer = %peer.name,
                        endpoint = %endpoint,
                        error = %err,
                        "Tailscale direct UDP handshake failed; falling back to DERP relay"
                    );
                }
            }
        }

        let derp_client = self.get_or_connect_derp(derp_node.as_ref()).await?;
        let rx = derp_client.subscribe_peer(peer.node_key);
        let transport: Arc<dyn WgPacketTransport> = Arc::new(DerpWgTransport {
            client: derp_client,
            peer_key: peer.node_key,
            rx: Mutex::new(rx),
        });
        let wg_cfg = WireGuardOutboundConfig {
            tag: self.config.tag.clone(),
            server: "127.0.0.1".to_owned(),
            server_port: 41641,
            peer: WireGuardPeerConfig {
                private_key: zurvan_crypto::SecretKey::new(self.state.node_private_key),
                peer_public_key: peer.node_key,
                preshared_key: None,
                reserved: [0; 3],
                mtu: 1280,
                keepalive_secs: 25,
                amnezia: None,
            },
            local_addresses: vec![format!("{local_v4}/32")],
            connect_timeout: Duration::from_secs(10),
        };
        let wg = Arc::new(WireGuardOutbound::new(wg_cfg)?.with_transport(transport));
        wg.ensure_handshake().await?;
        info!(
            tag = %self.config.tag,
            peer = %peer.name,
            "Tailscale peer tunnel established via DERP relay"
        );
        self.peer_outbounds.insert(peer.node_key, Arc::clone(&wg));
        Ok((wg, effective_dest))
    }
}

impl Outbound for TailscaleOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            self.ensure_synced().await?;
            let (wg, effective_dest) = self.get_or_connect_peer_wg(&meta.destination).await?;
            let mut next_meta = meta.clone();
            next_meta.destination = effective_dest;
            wg.dial_tcp(&next_meta).await
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            self.ensure_synced().await?;
            let (wg, effective_dest) = self.get_or_connect_peer_wg(&meta.destination).await?;
            let mut next_meta = meta.clone();
            next_meta.destination = effective_dest;
            wg.dial_udp(&next_meta).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tailscale_control_derp_disco_and_netmap_roundtrip() {
        let state = TailscaleNodeState::generate();
        let node_str = format_ts_key("nodekey:", &state.node_public_key());
        assert_eq!(parse_ts_key(&node_str).unwrap(), state.node_public_key());

        let ctrl_cfg = TailscaleControlConfig {
            advertise_exit_node: true,
            hostname: "zurvan-node".to_owned(),
            ..TailscaleControlConfig::default()
        };
        let reg = ctrl_cfg.build_register_request(&state);
        assert!(reg.advertise_routes.iter().any(|r| r == "0.0.0.0/0"));
        assert!(reg.advertise_routes.iter().any(|r| r == "::/0"));

        let ts_frame = encode_ts2021_frame(TS2021_MSG_TRANSPORT, b"hello-ts2021").unwrap();
        let (kind, body) = decode_ts2021_frame(&ts_frame).unwrap();
        assert_eq!(kind, TS2021_MSG_TRANSPORT);
        assert_eq!(body, b"hello-ts2021");

        let (mut c, mut s) = tokio::io::duplex(4096);
        let peer_k = [0x42_u8; 32];
        let sent = DerpFrame::SendPacket {
            dst_key: peer_k,
            payload: b"wg-encrypted".to_vec(),
        };
        write_derp_frame(&mut c, &sent).await.unwrap();
        let got = read_derp_frame(&mut s).await.unwrap();
        assert_eq!(got, sent);

        let disco_msg = DiscoMessage::Pong {
            tx_id: [7; 12],
            src: "203.0.113.9:41641".parse().unwrap(),
        };
        let enc_disco = encode_disco_message(&disco_msg);
        assert_eq!(decode_disco_message(&enc_disco).unwrap(), disco_msg);

        let mut table = DiscoEndpointTable::new();
        table.upsert_peer(peer_k, 1, None);
        table.record_pong(
            peer_k,
            "203.0.113.9:41641".parse().unwrap(),
            Duration::from_millis(12),
        );
        assert_eq!(
            table.best_direct_endpoint(&peer_k, Duration::from_secs(30)),
            Some("203.0.113.9:41641".parse().unwrap())
        );

        let peer_ip: IpAddr = "100.64.0.10".parse().unwrap();
        let map = NetMap {
            self_addresses: vec!["100.64.0.2".parse().unwrap()],
            self_node_key: state.node_public_key(),
            peers: vec![TailscalePeer {
                id: 1,
                name: "exit-eu.tailnet.ts.net".to_owned(),
                node_key: peer_k,
                disco_key: [0x11; 32],
                addresses: vec![peer_ip],
                allowed_ips: vec!["10.20.0.0/16".parse().unwrap()],
                endpoints: vec!["198.51.100.5:41641".parse().unwrap()],
                home_derp: 1,
                is_exit_node: true,
            }],
            derp_map: DerpMap::default(),
            dns: MagicDnsConfig {
                suffix: "tailnet.ts.net".to_owned(),
                resolvers: vec!["100.100.100.100".parse().unwrap()],
            },
        };
        assert_eq!(map.resolve_magic_dns("exit-eu"), vec![peer_ip]);
        assert_eq!(
            map.select_peer_for_ip("10.20.1.5".parse().unwrap(), None)
                .map(|p| p.id),
            Some(1)
        );
        assert_eq!(
            map.select_peer_for_ip("8.8.8.8".parse().unwrap(), Some("exit-eu"))
                .map(|p| p.id),
            Some(1)
        );
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn nacl_box_matches_standard_test_vector() {
        let alice_sk: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_pk: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let bob_sk: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let alice_pk: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let nonce: [u8; 24] = [
            0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc,
            0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        ];
        let msg: Vec<u8> = vec![
            0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb,
            0x0c, 0x7b, 0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b,
            0x64, 0x24, 0x4f, 0xfc, 0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7,
            0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29, 0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4,
            0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31, 0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46,
            0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57, 0xe2, 0xf6, 0x55, 0x6a,
            0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde, 0x04, 0x89,
            0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
            0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38,
            0x48, 0x64, 0x5e, 0x07, 0x05,
        ];
        let expected: Vec<u8> = vec![
            0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5, 0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33,
            0x05, 0xd9, 0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
            0x32, 0xfc, 0x76, 0xce, 0x48, 0x33, 0x2e, 0xa7, 0x16, 0x4d, 0x96, 0xa4, 0x47, 0x6f,
            0xb8, 0xc5, 0x31, 0xa1, 0x18, 0x6a, 0xc0, 0xdf, 0xc1, 0x7c, 0x98, 0xdc, 0xe8, 0x7b,
            0x4d, 0xa7, 0xf0, 0x11, 0xec, 0x48, 0xc9, 0x72, 0x71, 0xd2, 0xc2, 0x0f, 0x9b, 0x92,
            0x8f, 0xe2, 0x27, 0x0d, 0x6f, 0xb8, 0x63, 0xd5, 0x17, 0x38, 0xb4, 0x8e, 0xee, 0xe3,
            0x14, 0xa7, 0xcc, 0x8a, 0xb9, 0x32, 0x16, 0x45, 0x48, 0xe5, 0x26, 0xae, 0x90, 0x22,
            0x43, 0x68, 0x51, 0x7a, 0xcf, 0xea, 0xbd, 0x6b, 0xb3, 0x73, 0x2b, 0xc0, 0xe9, 0xda,
            0x99, 0x83, 0x2b, 0x61, 0xca, 0x01, 0xb6, 0xde, 0x56, 0x24, 0x4a, 0x9e, 0x88, 0xd5,
            0xf9, 0xb3, 0x79, 0x73, 0xf6, 0x22, 0xa4, 0x3d, 0x14, 0xa6, 0x59, 0x9b, 0x1f, 0x65,
            0x4c, 0xb4, 0x5a, 0x74, 0xe3, 0x55, 0xa5,
        ];
        let mut sealed = nacl_box_seal(&msg, &nonce, &bob_pk, &alice_sk);
        assert_eq!(sealed, expected);
        let opened = nacl_box_open(&sealed, &nonce, &alice_pk, &bob_sk).unwrap();
        assert_eq!(opened, msg);
        sealed[0] ^= 0x01;
        assert!(nacl_box_open(&sealed, &nonce, &alice_pk, &bob_sk).is_err());
    }

    #[test]
    fn parse_derp_map_and_register_auth_url() {
        let map_json = br#"{
            "Node": { "Addresses": ["100.64.0.9/32"] },
            "Peers": [],
            "DERPMap": {
                "Regions": {
                    "4": {
                        "RegionID": 4,
                        "RegionCode": "fra",
                        "RegionName": "Frankfurt",
                        "Nodes": [
                            { "Name": "4a", "RegionID": 4, "HostName": "derp4.tailscale.com", "IPv4": "198.51.100.4", "DERPPort": 443 }
                        ]
                    }
                }
            }
        }"#;
        let nm = parse_map_response_json(map_json, [1_u8; 32]).unwrap();
        let node = nm.derp_map.pick_node(4).unwrap();
        assert_eq!(node.host_name, "derp4.tailscale.com");
        assert_eq!(node.derp_port, 443);

        let reg_pending = parse_register_response_json(
            br#"{"MachineAuthorized":false,"AuthURL":"https://login.tailscale.com/a/abc123"}"#,
        )
        .unwrap();
        assert!(!reg_pending.machine_authorized);
        assert_eq!(
            reg_pending.auth_url.as_deref(),
            Some("https://login.tailscale.com/a/abc123")
        );

        let reg_ok = parse_register_response_json(br#"{"MachineAuthorized":true}"#).unwrap();
        assert!(reg_ok.machine_authorized);
    }

    #[tokio::test]
    async fn derp_client_handshake_and_packet_relay_roundtrip() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let server_state = TailscaleNodeState::generate();
        let client_state = TailscaleNodeState::generate();
        let peer_key = [0xab_u8; 32];
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        let server_priv = server_state.node_private_key;
        let server_pub = server_state.node_public_key();
        let expected_client_pub = client_state.node_public_key();

        let server_task = tokio::spawn(async move {
            let mut req_buf = [0_u8; 512];
            let n = server_io.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.contains("GET /derp HTTP/1.1"));
            assert!(req_text.contains("Upgrade: DERP"));

            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            write_derp_frame(&mut server_io, &DerpFrame::ServerKey(server_pub))
                .await
                .unwrap();

            let client_info = read_derp_frame(&mut server_io).await.unwrap();
            let DerpFrame::ClientInfo { node_key, payload } = client_info else {
                panic!("expected ClientInfo");
            };
            assert_eq!(node_key, expected_client_pub);
            let mut nonce = [0_u8; 24];
            nonce.copy_from_slice(&payload[..24]);
            let plain = nacl_box_open(&payload[24..], &nonce, &node_key, &server_priv).unwrap();
            assert_eq!(plain, br#"{"version":2}"#);

            write_derp_frame(&mut server_io, &DerpFrame::ServerInfo(b"{}".to_vec()))
                .await
                .unwrap();
            let pref = read_derp_frame(&mut server_io).await.unwrap();
            assert_eq!(pref, DerpFrame::NotePreferred(true));

            let sent = read_derp_frame(&mut server_io).await.unwrap();
            let DerpFrame::SendPacket { dst_key, payload } = sent else {
                panic!("expected SendPacket");
            };
            assert_eq!(dst_key, peer_key);
            assert_eq!(payload, b"wg-handshake-init");

            write_derp_frame(
                &mut server_io,
                &DerpFrame::RecvPacket {
                    src_key: peer_key,
                    payload: b"wg-handshake-resp".to_vec(),
                },
            )
            .await
            .unwrap();
        });

        let client = DerpClient::connect_on_stream(
            client_io,
            "derp.test",
            client_state.node_private_key,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut rx = client.subscribe_peer(peer_key);
        client
            .send_packet(peer_key, b"wg-handshake-init".to_vec())
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"wg-handshake-resp");
        server_task.await.unwrap();
    }
}
