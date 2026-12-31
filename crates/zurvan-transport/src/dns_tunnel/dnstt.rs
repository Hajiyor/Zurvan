use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use rand::{Rng as _, RngCore as _};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::{DNSTT_NOISE_PROLOGUE, NoiseStream, X25519Keypair};
use zurvan_net::{UdpSocketFactory, UdpSocketOptions};

use crate::dns_tunnel::codec::{
    DnsRecordType, build_dns_query, build_dns_response, decode_query_name, encode_query_name,
    extract_dns_response_payload, max_upstream_payload_bytes, parse_dns_query,
};
use crate::dns_tunnel::kcp::{KcpConfig, KcpStream};
use crate::dns_tunnel::resolver::ResolverPool;
use crate::mux::{MuxConfig, MuxSession, MuxStream};

const NOIZ_MAGIC: u8 = 0x9d;
const NOIZ_NONCE_LEN: usize = 8;
const MAX_DNSTT_SESSIONS: usize = 1024;
const DNSTT_SESSION_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsttWireMode {
    Dnstt,
    VayDns {
        client_id_size: usize,
        record_type: DnsRecordType,
        max_qname_len: usize,
        dnstt_compat: bool,
    },
    NoizDns {
        randomize_case: bool,
        chaff_max: usize,
    },
}

impl DnsttWireMode {
    pub const fn record_type(self) -> DnsRecordType {
        match self {
            Self::Dnstt | Self::NoizDns { .. } => DnsRecordType::Txt,
            Self::VayDns {
                record_type,
                dnstt_compat,
                ..
            } => {
                if dnstt_compat {
                    DnsRecordType::Txt
                } else {
                    record_type
                }
            }
        }
    }

    pub const fn max_qname_len(self) -> usize {
        match self {
            Self::Dnstt | Self::NoizDns { .. } => 253,
            Self::VayDns {
                max_qname_len,
                dnstt_compat,
                ..
            } => {
                if dnstt_compat {
                    253
                } else {
                    max_qname_len
                }
            }
        }
    }

    pub const fn client_id_size(self) -> usize {
        match self {
            Self::Dnstt | Self::NoizDns { .. } => 8,
            Self::VayDns {
                client_id_size,
                dnstt_compat,
                ..
            } => {
                if dnstt_compat {
                    8
                } else if client_id_size == 0 {
                    2
                } else if client_id_size > 8 {
                    8
                } else {
                    client_id_size
                }
            }
        }
    }

    pub const fn randomize_case(self) -> bool {
        match self {
            Self::NoizDns { randomize_case, .. } => randomize_case,
            Self::Dnstt | Self::VayDns { .. } => false,
        }
    }
}

pub fn encode_upstream_frame(
    mode: DnsttWireMode,
    client_id: &[u8],
    packet: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    match mode {
        DnsttWireMode::Dnstt
        | DnsttWireMode::VayDns {
            dnstt_compat: true, ..
        } => {
            let mut out = Vec::with_capacity(8 + 16 + packet.map_or(0, <[u8]>::len));
            out.extend_from_slice(&client_id[..8.min(client_id.len())]);
            while out.len() < 8 {
                out.push(0);
            }
            let pad_len: u8 = if packet.is_some() { 3 } else { 8 };
            out.push(0xe0 + pad_len);
            let mut pad = [0_u8; 8];
            rng.fill_bytes(&mut pad[..usize::from(pad_len)]);
            out.extend_from_slice(&pad[..usize::from(pad_len)]);
            if let Some(pkt) = packet {
                if pkt.len() >= 0xe0 {
                    return Err(ZurvanError::Protocol(
                        "DNSTT upstream packet exceeds 223-byte limit".into(),
                    ));
                }
                out.push(pkt.len() as u8);
                out.extend_from_slice(pkt);
            }
            Ok(out)
        }
        DnsttWireMode::VayDns {
            client_id_size,
            dnstt_compat: false,
            ..
        } => {
            let cid_len = client_id_size.clamp(1, 8);
            let mut out = Vec::with_capacity(cid_len + 5 + packet.map_or(0, <[u8]>::len));
            out.extend_from_slice(&client_id[..cid_len.min(client_id.len())]);
            while out.len() < cid_len {
                out.push(0);
            }
            if let Some(pkt) = packet {
                if pkt.len() > 255 {
                    return Err(ZurvanError::Protocol(
                        "VayDNS upstream packet exceeds 255-byte limit".into(),
                    ));
                }
                out.push(pkt.len() as u8);
                out.extend_from_slice(pkt);
            } else {
                out.push(0);
                let mut nonce = [0_u8; 4];
                rng.fill_bytes(&mut nonce);
                out.extend_from_slice(&nonce);
            }
            Ok(out)
        }
        DnsttWireMode::NoizDns { chaff_max, .. } => {
            let mut plain = Vec::with_capacity(12 + chaff_max + packet.map_or(0, <[u8]>::len));
            plain.extend_from_slice(&client_id[..8.min(client_id.len())]);
            while plain.len() < 8 {
                plain.push(0);
            }
            let chaff_len = if chaff_max > 0 {
                rng.gen_range(1..=chaff_max.min(16))
            } else {
                0
            };
            plain.push(chaff_len as u8);
            let mut chaff = vec![0_u8; chaff_len];
            rng.fill_bytes(&mut chaff);
            plain.extend_from_slice(&chaff);
            if let Some(pkt) = packet {
                if pkt.len() > 200 {
                    return Err(ZurvanError::Protocol(
                        "NoizDNS upstream packet exceeds 200-byte limit".into(),
                    ));
                }
                plain.push(pkt.len() as u8);
                plain.extend_from_slice(pkt);
            } else {
                plain.push(0);
            }
            let mut nonce = [0_u8; NOIZ_NONCE_LEN];
            rng.fill_bytes(&mut nonce);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"zurvan-noizdns-v1");
            hasher.update(&nonce);
            let mut xof = hasher.finalize_xof();
            let mut ks = vec![0_u8; plain.len()];
            xof.fill(&mut ks);
            let mut out = Vec::with_capacity(1 + NOIZ_NONCE_LEN + plain.len());
            out.push(NOIZ_MAGIC);
            out.extend_from_slice(&nonce);
            for (b, k) in plain.into_iter().zip(ks.into_iter()) {
                out.push(b ^ k);
            }
            Ok(out)
        }
    }
}

pub fn decode_upstream_frame(
    mode: DnsttWireMode,
    raw: &[u8],
    allow_auto_detect_noiz: bool,
) -> Result<(Vec<u8>, Vec<Bytes>)> {
    if (matches!(mode, DnsttWireMode::NoizDns { .. }) || allow_auto_detect_noiz)
        && raw.len() >= 1 + NOIZ_NONCE_LEN + 10
        && raw[0] == NOIZ_MAGIC
    {
        let nonce = &raw[1..1 + NOIZ_NONCE_LEN];
        let body = &raw[1 + NOIZ_NONCE_LEN..];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"zurvan-noizdns-v1");
        hasher.update(nonce);
        let mut xof = hasher.finalize_xof();
        let mut ks = vec![0_u8; body.len()];
        xof.fill(&mut ks);
        let mut plain = Vec::with_capacity(body.len());
        for (&b, k) in body.iter().zip(ks.into_iter()) {
            plain.push(b ^ k);
        }
        if plain.len() < 10 {
            return Err(ZurvanError::Protocol("truncated NoizDNS frame".into()));
        }
        let cid = plain[..8].to_vec();
        let chaff_len = usize::from(plain[8]);
        let idx = 9 + chaff_len;
        if idx >= plain.len() {
            return Err(ZurvanError::Protocol("invalid NoizDNS chaff length".into()));
        }
        let data_len = usize::from(plain[idx]);
        if data_len == 0 {
            return Ok((cid, Vec::new()));
        }
        if idx + 1 + data_len > plain.len() {
            return Err(ZurvanError::Protocol("truncated NoizDNS payload".into()));
        }
        return Ok((
            cid,
            vec![Bytes::copy_from_slice(&plain[idx + 1..idx + 1 + data_len])],
        ));
    }

    match mode {
        DnsttWireMode::Dnstt
        | DnsttWireMode::NoizDns { .. }
        | DnsttWireMode::VayDns {
            dnstt_compat: true, ..
        } => {
            if raw.len() < 8 {
                return Err(ZurvanError::Protocol("truncated DNSTT client id".into()));
            }
            let cid = raw[..8].to_vec();
            let mut idx = 8;
            let mut packets = Vec::new();
            while idx < raw.len() {
                let tag = raw[idx];
                idx += 1;
                if tag >= 0xe0 {
                    let pad = usize::from(tag - 0xe0);
                    if idx + pad > raw.len() {
                        break;
                    }
                    idx += pad;
                } else {
                    let len = usize::from(tag);
                    if idx + len > raw.len() {
                        break;
                    }
                    if len > 0 {
                        packets.push(Bytes::copy_from_slice(&raw[idx..idx + len]));
                    }
                    idx += len;
                }
            }
            Ok((cid, packets))
        }
        DnsttWireMode::VayDns {
            client_id_size,
            dnstt_compat: false,
            ..
        } => {
            let cid_len = client_id_size.clamp(1, 8);
            if raw.len() <= cid_len {
                return Err(ZurvanError::Protocol("truncated VayDNS frame".into()));
            }
            let cid = raw[..cid_len].to_vec();
            let data_len = usize::from(raw[cid_len]);
            if data_len == 0 {
                return Ok((cid, Vec::new()));
            }
            if cid_len + 1 + data_len > raw.len() {
                return Err(ZurvanError::Protocol("truncated VayDNS data".into()));
            }
            Ok((
                cid,
                vec![Bytes::copy_from_slice(
                    &raw[cid_len + 1..cid_len + 1 + data_len],
                )],
            ))
        }
    }
}

pub fn encode_downstream_packets(packets: &[Bytes], max_bytes: usize) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(max_bytes.min(1200));
    for pkt in packets {
        if out.len() + 2 + pkt.len() > max_bytes {
            break;
        }
        out.put_u16(pkt.len() as u16);
        out.extend_from_slice(pkt);
    }
    out.to_vec()
}

pub fn decode_downstream_packets(raw: &[u8]) -> Vec<Bytes> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx + 2 <= raw.len() {
        let len = u16::from_be_bytes([raw[idx], raw[idx + 1]]) as usize;
        idx += 2;
        if idx + len > raw.len() {
            break;
        }
        if len > 0 {
            out.push(Bytes::copy_from_slice(&raw[idx..idx + len]));
        }
        idx += len;
    }
    out
}

#[derive(Debug, Clone)]
pub struct DnsttClientConfig {
    pub domain: String,
    pub server_pubkey: [u8; 32],
    pub mode: DnsttWireMode,
    pub edns_payload_size: u16,
    pub poll_interval: Duration,
    pub kcp: KcpConfig,
    pub mux: MuxConfig,
}

impl DnsttClientConfig {
    pub fn new(domain: impl Into<String>, server_pubkey: [u8; 32]) -> Self {
        Self {
            domain: domain.into(),
            server_pubkey,
            mode: DnsttWireMode::Dnstt,
            edns_payload_size: 1232,
            poll_interval: Duration::from_millis(25),
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }
}

pub struct DnsttClient {
    mux: Arc<MuxSession>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for DnsttClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsttClient").finish()
    }
}

impl DnsttClient {
    pub async fn connect(
        cfg: DnsttClientConfig,
        resolvers: Arc<ResolverPool>,
        parent_cancel: &CancellationToken,
    ) -> Result<Self> {
        let cancel = parent_cancel.child_token();
        let cid_len = cfg.mode.client_id_size();
        let mut client_id = vec![0_u8; cid_len];
        rand::thread_rng().fill_bytes(&mut client_id);

        let max_up = max_upstream_payload_bytes(&cfg.domain, cfg.mode.max_qname_len());
        let overhead = match cfg.mode {
            DnsttWireMode::Dnstt
            | DnsttWireMode::VayDns {
                dnstt_compat: true, ..
            } => 16,
            DnsttWireMode::VayDns {
                dnstt_compat: false,
                ..
            } => cid_len + 2,
            DnsttWireMode::NoizDns { chaff_max, .. } => 1 + NOIZ_NONCE_LEN + 10 + chaff_max.min(16),
        };
        let kcp_mtu = max_up.saturating_sub(overhead).clamp(40, 200);
        let mut kcp_cfg = cfg.kcp;
        kcp_cfg.mtu = kcp_mtu;

        let (kcp_tx, mut kcp_out_rx) = mpsc::channel::<Bytes>(2048);
        let (kcp_in_tx, kcp_rx) = mpsc::channel::<Bytes>(2048);

        let kcp_stream = KcpStream::spawn(kcp_cfg, kcp_tx, kcp_rx, &cancel);

        let io_cancel = cancel.clone();
        let domain = cfg.domain.clone();
        let mode = cfg.mode;
        let rr_type = mode.record_type();
        let max_qname_len = mode.max_qname_len();
        let randomize_case = mode.randomize_case();
        let edns = cfg.edns_payload_size;
        let poll_interval = cfg.poll_interval;
        let tx_seq = Arc::new(AtomicU16::new(rand::thread_rng().r#gen()));

        tokio::spawn(async move {
            let mut poll_ticker = tokio::time::interval(poll_interval);
            poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let inflight = Arc::new(tokio::sync::Semaphore::new(8));
            let fast_poll = Arc::new(tokio::sync::Notify::new());
            loop {
                let maybe_pkt = tokio::select! {
                    biased;
                    () = io_cancel.cancelled() => break,
                    pkt = kcp_out_rx.recv() => match pkt {
                        Some(p) => Some(p),
                        None => break,
                    },
                    () = fast_poll.notified() => {
                        if inflight.available_permits() <= 2 {
                            continue;
                        }
                        None
                    }
                    _ = poll_ticker.tick() => {
                        if inflight.available_permits() <= 2 {
                            continue;
                        }
                        None
                    }
                };
                let Ok(frame) = encode_upstream_frame(mode, &client_id, maybe_pkt.as_deref())
                else {
                    continue;
                };
                let Ok(qname) = encode_query_name(&frame, &domain, max_qname_len, randomize_case)
                else {
                    continue;
                };
                let tx_id = tx_seq.fetch_add(1, Ordering::Relaxed);
                let Ok(query) = build_dns_query(tx_id, &qname, rr_type, edns) else {
                    continue;
                };
                let permit = tokio::select! {
                    biased;
                    () = io_cancel.cancelled() => break,
                    res = Arc::clone(&inflight).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let resolvers_ref = Arc::clone(&resolvers);
                let domain_ref = domain.clone();
                let kcp_in_ref = kcp_in_tx.clone();
                let fast_poll_ref = Arc::clone(&fast_poll);
                let cancel_ref = io_cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(resp) = resolvers_ref.exchange(&query).await
                        && let Ok((_rid, payload)) =
                            extract_dns_response_payload(&resp, rr_type, &domain_ref)
                    {
                        let pkts = decode_downstream_packets(&payload);
                        if !pkts.is_empty() {
                            fast_poll_ref.notify_one();
                        }
                        for pkt in pkts {
                            if kcp_in_ref.send(pkt).await.is_err() {
                                cancel_ref.cancel();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let noise_stream =
            NoiseStream::connect_nk(kcp_stream, DNSTT_NOISE_PROLOGUE, cfg.server_pubkey).await?;
        let mux = MuxSession::new(noise_stream, true, cfg.mux, &cancel);
        Ok(Self { mux, cancel })
    }

    pub async fn open_stream(&self) -> Result<MuxStream> {
        self.mux.open_stream().await
    }

    pub fn mux(&self) -> &Arc<MuxSession> {
        &self.mux
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

#[derive(Debug, Clone)]
pub struct DnsttServerConfig {
    pub domain: String,
    pub server_privkey: [u8; 32],
    pub mode: DnsttWireMode,
    pub auto_detect_noiz: bool,
    pub max_response_bytes: usize,
    pub kcp: KcpConfig,
    pub mux: MuxConfig,
}

impl DnsttServerConfig {
    pub fn new(domain: impl Into<String>, server_privkey: [u8; 32]) -> Self {
        Self {
            domain: domain.into(),
            server_privkey,
            mode: DnsttWireMode::Dnstt,
            auto_detect_noiz: true,
            max_response_bytes: 900,
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }
}

struct ServerClientSession {
    kcp_in_tx: mpsc::Sender<Bytes>,
    down_queue: Arc<Mutex<VecDeque<Bytes>>>,
    down_notify: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
    last_activity: Mutex<Instant>,
}

pub struct DnsttServer {
    cfg: DnsttServerConfig,
    sessions: DashMap<Vec<u8>, Arc<ServerClientSession>>,
    accept_tx: mpsc::Sender<MuxStream>,
    accept_rx: Mutex<mpsc::Receiver<MuxStream>>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for DnsttServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsttServer")
            .field("domain", &self.cfg.domain)
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl DnsttServer {
    pub fn new(cfg: DnsttServerConfig, parent_cancel: &CancellationToken) -> Arc<Self> {
        let (accept_tx, accept_rx) = mpsc::channel(128);
        Arc::new(Self {
            cfg,
            sessions: DashMap::new(),
            accept_tx,
            accept_rx: Mutex::new(accept_rx),
            cancel: parent_cancel.child_token(),
        })
    }

    pub async fn accept_stream(&self) -> Result<MuxStream> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ZurvanError::Closed("dnstt server closed"))
    }

    pub async fn handle_dns_query(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        let parsed = parse_dns_query(raw_query)?;
        let rr_type = DnsRecordType::from_hickory(parsed.qtype)
            .unwrap_or_else(|| self.cfg.mode.record_type());
        if let DnsttWireMode::VayDns {
            record_type,
            dnstt_compat: false,
            ..
        } = self.cfg.mode
            && rr_type != record_type
        {
            return Err(ZurvanError::Protocol(format!(
                "VayDNS record type mismatch: expected {record_type:?}, got {rr_type:?}"
            )));
        }
        let decoded = decode_query_name(&parsed.qname, &self.cfg.domain)?;
        let (cid, packets) =
            decode_upstream_frame(self.cfg.mode, &decoded, self.cfg.auto_detect_noiz)?;

        self.evict_stale_sessions();
        let session = if let Some(existing) = self.sessions.get(&cid) {
            Arc::clone(existing.value())
        } else {
            if packets.is_empty() {
                return build_dns_response(&parsed, rr_type, &self.cfg.domain, &[]);
            }
            self.get_or_create_session(cid)?
        };
        *session.last_activity.lock().await = Instant::now();
        let had_upstream = !packets.is_empty();
        for pkt in packets {
            if let Err(err) = session.kcp_in_tx.try_send(pkt) {
                tracing::warn!(error = %err, "dnstt kcp_in channel full or closed");
            }
        }

        let cap = match rr_type {
            DnsRecordType::Txt | DnsRecordType::Null => self.cfg.max_response_bytes.min(1100),
            DnsRecordType::A | DnsRecordType::Aaaa => self.cfg.max_response_bytes.min(220),
            DnsRecordType::Cname
            | DnsRecordType::Ns
            | DnsRecordType::Mx
            | DnsRecordType::Srv
            | DnsRecordType::Caa => {
                max_upstream_payload_bytes(&self.cfg.domain, 250).saturating_sub(4)
            }
        };

        // Briefly wait for KCP ACK / Noise / backend response so it piggybacks on this DNS reply.
        if had_upstream && session.down_queue.lock().await.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(25),
                session.down_notify.notified(),
            )
            .await;
        }

        let mut to_send = Vec::new();
        let mut used = 0_usize;
        {
            let mut q = session.down_queue.lock().await;
            while let Some(front) = q.front() {
                if used + 2 + front.len() > cap {
                    break;
                }
                if let Some(pkt) = q.pop_front() {
                    used += 2 + pkt.len();
                    to_send.push(pkt);
                }
            }
        }

        let resp_payload = encode_downstream_packets(&to_send, cap);
        build_dns_response(&parsed, rr_type, &self.cfg.domain, &resp_payload)
    }

    fn evict_stale_sessions(&self) {
        self.sessions.retain(|_, s| {
            let expired = s
                .last_activity
                .try_lock()
                .is_ok_and(|t| t.elapsed() >= DNSTT_SESSION_IDLE);
            let alive = !s.cancel.is_cancelled() && !expired;
            if !alive {
                s.cancel.cancel();
            }
            alive
        });
    }

    fn get_or_create_session(&self, cid: Vec<u8>) -> Result<Arc<ServerClientSession>> {
        if let Some(existing) = self.sessions.get(&cid) {
            return Ok(Arc::clone(existing.value()));
        }
        if self.sessions.len() >= MAX_DNSTT_SESSIONS {
            return Err(ZurvanError::LimitExceeded(
                "dnstt server max concurrent sessions reached".into(),
            ));
        }
        let sess_cancel = self.cancel.child_token();
        let (kcp_in_tx, kcp_in_rx) = mpsc::channel::<Bytes>(2048);
        let (kcp_out_tx, mut kcp_out_rx) = mpsc::channel::<Bytes>(2048);
        let down_queue = Arc::new(Mutex::new(VecDeque::<Bytes>::with_capacity(128)));
        let down_notify = Arc::new(tokio::sync::Notify::new());

        let dq_writer = Arc::clone(&down_queue);
        let dq_notify = Arc::clone(&down_notify);
        let dq_cancel = sess_cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = dq_cancel.cancelled() => break,
                    maybe_pkt = kcp_out_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        let mut q = dq_writer.lock().await;
                        if q.len() < 2048 {
                            q.push_back(pkt);
                            drop(q);
                            dq_notify.notify_waiters();
                        } else {
                            tracing::warn!("dnstt downstream queue full; dropping packet");
                        }
                    }
                }
            }
        });

        let mut kcp_cfg = self.cfg.kcp;
        let max_down_mtu = match self.cfg.mode.record_type() {
            DnsRecordType::Txt | DnsRecordType::Null => 200,
            DnsRecordType::A | DnsRecordType::Aaaa => 180,
            DnsRecordType::Cname
            | DnsRecordType::Ns
            | DnsRecordType::Mx
            | DnsRecordType::Srv
            | DnsRecordType::Caa => max_upstream_payload_bytes(&self.cfg.domain, 240)
                .saturating_sub(8)
                .clamp(56, 128),
        };
        kcp_cfg.mtu = kcp_cfg.mtu.clamp(40, max_down_mtu);
        let kcp_stream = KcpStream::spawn(kcp_cfg, kcp_out_tx, kcp_in_rx, &sess_cancel);
        let privkey = self.cfg.server_privkey;
        let mux_cfg = self.cfg.mux;
        let accept_tx = self.accept_tx.clone();
        let run_cancel = sess_cancel.clone();

        tokio::spawn(async move {
            let kp = X25519Keypair::from_secret_bytes(privkey);
            let Ok(noise_stream) =
                NoiseStream::accept_nk(kcp_stream, DNSTT_NOISE_PROLOGUE, kp).await
            else {
                run_cancel.cancel();
                return;
            };
            let mux = MuxSession::new(noise_stream, false, mux_cfg, &run_cancel);
            loop {
                tokio::select! {
                    biased;
                    () = run_cancel.cancelled() => break,
                    res = mux.accept_stream() => {
                        match res {
                            Ok(stream) => {
                                if accept_tx.send(stream).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            run_cancel.cancel();
        });

        let session = Arc::new(ServerClientSession {
            kcp_in_tx,
            down_queue,
            down_notify,
            cancel: sess_cancel,
            last_activity: Mutex::new(Instant::now()),
        });
        self.sessions.insert(cid, Arc::clone(&session));
        Ok(session)
    }

    pub async fn serve_udp(self: Arc<Self>, bind_addr: SocketAddr) -> Result<()> {
        let sock =
            Arc::new(UdpSocketFactory::new(UdpSocketOptions::default()).bind_tokio(bind_addr)?);
        let mut buf = vec![0_u8; 4096];
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => break,
                res = sock.recv_from(&mut buf) => {
                    let (n, peer) = res?;
                    let query = buf[..n].to_vec();
                    let srv = Arc::clone(&self);
                    let s = Arc::clone(&sock);
                    tokio::spawn(async move {
                        if let Ok(resp) = srv.handle_dns_query(&query).await {
                            let _ = s.send_to(&resp, peer).await;
                        }
                    });
                }
            }
        }
        for entry in &self.sessions {
            entry.value().cancel.cancel();
        }
        Ok(())
    }
}
