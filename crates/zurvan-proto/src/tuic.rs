use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use zurvan_common::{Address, Host, Result, ZurvanError};
use zurvan_crypto::constant_time_eq;

pub const TUIC_V5_VERSION: u8 = 0x05;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TuicCommand {
    Authenticate = 0x00,
    Connect = 0x01,
    Packet = 0x02,
    Dissociate = 0x03,
    Heartbeat = 0x04,
}

impl TuicCommand {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x00 => Ok(Self::Authenticate),
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Packet),
            0x03 => Ok(Self::Dissociate),
            0x04 => Ok(Self::Heartbeat),
            other => Err(ZurvanError::Protocol(format!(
                "unknown TUIC v5 command: {other:#x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuicUdpRelayMode {
    #[default]
    Native,

    Quic,
}

pub fn derive_tuic_exporter_token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> Result<[u8; 32]> {
    let mut token = [0_u8; 32];
    conn.export_keying_material(&mut token, uuid, password)
        .map_err(|_| {
            ZurvanError::Protocol("TUIC v5 TLS keying material export failed".to_owned())
        })?;
    Ok(token)
}

pub fn encode_tuic_auth(uuid: &[u8; 16], token: &[u8; 32]) -> [u8; 50] {
    let mut out = [0_u8; 50];
    out[0] = TUIC_V5_VERSION;
    out[1] = TuicCommand::Authenticate as u8;
    out[2..18].copy_from_slice(uuid);
    out[18..50].copy_from_slice(token);
    out
}

pub fn verify_tuic_auth(
    frame: &[u8],
    expected_uuid: &[u8; 16],
    expected_token: &[u8; 32],
) -> Result<()> {
    if frame.len() < 50
        || frame[0] != TUIC_V5_VERSION
        || frame[1] != TuicCommand::Authenticate as u8
    {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 auth frame".to_owned(),
        ));
    }
    if !constant_time_eq(&frame[2..18], expected_uuid)
        || !constant_time_eq(&frame[18..50], expected_token)
    {
        return Err(ZurvanError::Protocol(
            "TUIC v5 authentication failed".to_owned(),
        ));
    }
    Ok(())
}

pub fn encode_tuic_connect(dest: &Address) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.push(TUIC_V5_VERSION);
    out.push(TuicCommand::Connect as u8);
    encode_tuic_addr(dest, &mut out)?;
    Ok(out)
}

pub fn decode_tuic_connect(buf: &[u8]) -> Result<(Address, usize)> {
    if buf.len() < 3 || buf[0] != TUIC_V5_VERSION || buf[1] != TuicCommand::Connect as u8 {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 Connect header".to_owned(),
        ));
    }
    let (addr, consumed) = decode_tuic_addr(&buf[2..])?;
    Ok((addr, 2 + consumed))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicPacket {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub address: Address,
    pub payload: Bytes,
}

pub fn encode_tuic_packet(pkt: &TuicPacket) -> Result<Bytes> {
    let size = u16::try_from(pkt.payload.len())
        .map_err(|_| ZurvanError::Protocol("TUIC v5 packet payload exceeds 64 KiB".to_owned()))?;
    let mut addr_bytes = Vec::with_capacity(32);
    encode_tuic_addr(&pkt.address, &mut addr_bytes)?;

    let mut out = BytesMut::with_capacity(10 + addr_bytes.len() + pkt.payload.len());
    out.put_u8(TUIC_V5_VERSION);
    out.put_u8(TuicCommand::Packet as u8);
    out.put_u16(pkt.assoc_id);
    out.put_u16(pkt.pkt_id);
    out.put_u8(pkt.frag_total);
    out.put_u8(pkt.frag_id);
    out.put_u16(size);
    out.put_slice(&addr_bytes);
    out.put_slice(&pkt.payload);
    Ok(out.freeze())
}

pub fn decode_tuic_packet(buf: &[u8]) -> Result<TuicPacket> {
    if buf.len() < 11 || buf[0] != TUIC_V5_VERSION || buf[1] != TuicCommand::Packet as u8 {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 Packet frame".to_owned(),
        ));
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_total = buf[6];
    let frag_id = buf[7];
    let size = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    let (address, consumed) = decode_tuic_addr(&buf[10..])?;
    let payload_start = 10 + consumed;
    if payload_start + size > buf.len() {
        return Err(ZurvanError::Protocol(
            "truncated TUIC v5 Packet payload".to_owned(),
        ));
    }
    Ok(TuicPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        address,
        payload: Bytes::copy_from_slice(&buf[payload_start..payload_start + size]),
    })
}

pub const fn encode_tuic_dissociate(assoc_id: u16) -> [u8; 4] {
    let id = assoc_id.to_be_bytes();
    [TUIC_V5_VERSION, TuicCommand::Dissociate as u8, id[0], id[1]]
}

pub const fn encode_tuic_heartbeat() -> [u8; 2] {
    [TUIC_V5_VERSION, TuicCommand::Heartbeat as u8]
}

#[derive(Debug)]
pub struct TuicUdpAssocTable {
    entries: DashMap<u16, AtomicU64>,
    max_assocs: usize,
    idle_timeout: Duration,
    epoch: Instant,
}

impl TuicUdpAssocTable {
    pub fn new(max_assocs: usize, idle_timeout: Duration) -> Self {
        Self {
            entries: DashMap::new(),
            max_assocs: max_assocs.max(16),
            idle_timeout,
            epoch: Instant::now(),
        }
    }

    pub fn touch(&self, assoc_id: u16) -> Result<()> {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(entry) = self.entries.get(&assoc_id) {
            entry.store(now_ms, Ordering::Relaxed);
            return Ok(());
        }
        if self.entries.len() >= self.max_assocs {
            return Err(ZurvanError::LimitExceeded(
                "TUIC v5 UDP association limit reached".to_owned(),
            ));
        }
        self.entries.insert(assoc_id, AtomicU64::new(now_ms));
        Ok(())
    }

    pub fn dissociate(&self, assoc_id: u16) -> bool {
        self.entries.remove(&assoc_id).is_some()
    }

    pub fn reap_idle(&self) -> usize {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let limit_ms = u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let mut reaped = 0_usize;
        self.entries.retain(|_, ts| {
            let alive = now_ms.saturating_sub(ts.load(Ordering::Relaxed)) < limit_ms;
            if !alive {
                reaped += 1;
            }
            alive
        });
        reaped
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn encode_tuic_addr(addr: &Address, out: &mut Vec<u8>) -> Result<()> {
    match &addr.host {
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| {
                ZurvanError::InvalidAddress("TUIC domain exceeds 255 bytes".to_owned())
            })?;
            out.push(0x00);
            out.push(len);
            out.extend_from_slice(domain.as_bytes());
        }
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    Ok(())
}

fn decode_tuic_addr(buf: &[u8]) -> Result<(Address, usize)> {
    let atyp = *buf
        .first()
        .ok_or_else(|| ZurvanError::Protocol("empty TUIC address".to_owned()))?;
    let (host, pos) = match atyp {
        0x00 => {
            let len =
                usize::from(*buf.get(1).ok_or_else(|| {
                    ZurvanError::Protocol("truncated TUIC domain len".to_owned())
                })?);
            if buf.len() < 2 + len + 2 {
                return Err(ZurvanError::Protocol("truncated TUIC domain".to_owned()));
            }
            let s = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 TUIC domain".to_owned()))?
                .to_owned();
            (Host::Domain(s), 2 + len)
        }
        0x01 => {
            if buf.len() < 7 {
                return Err(ZurvanError::Protocol("truncated TUIC IPv4".to_owned()));
            }
            (
                Host::Ip(IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]))),
                5,
            )
        }
        0x02 => {
            if buf.len() < 19 {
                return Err(ZurvanError::Protocol("truncated TUIC IPv6".to_owned()));
            }
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(oct))), 17)
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported TUIC address type: {other:#x}"
            )));
        }
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Ok((Address { host, port }, pos + 2))
}

#[derive(Debug, Clone)]
pub struct TuicOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub password: String,
    pub server_name: String,
    pub congestion_control: Option<String>,
    pub connect_timeout: std::time::Duration,
}

type TuicReassemblySlot = (
    u8,
    Address,
    std::collections::BTreeMap<u8, Bytes>,
    std::time::Instant,
);

const TUIC_REASSEMBLY_TTL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug)]
pub struct TuicUdpReassembler {
    max_in_flight: usize,
    in_flight: DashMap<(u16, u16), TuicReassemblySlot>,
}

impl TuicUdpReassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(16),
            in_flight: DashMap::new(),
        }
    }

    pub fn push(&self, pkt: TuicPacket) -> Option<(u16, Address, Bytes)> {
        if pkt.frag_total == 0 || pkt.frag_id >= pkt.frag_total {
            return None;
        }
        if pkt.frag_total == 1 {
            return Some((pkt.assoc_id, pkt.address, pkt.payload));
        }
        let now = std::time::Instant::now();
        let key = (pkt.assoc_id, pkt.pkt_id);
        if !self.in_flight.contains_key(&key) && self.in_flight.len() >= self.max_in_flight {
            self.in_flight
                .retain(|_, slot| now.saturating_duration_since(slot.3) < TUIC_REASSEMBLY_TTL);
            if self.in_flight.len() >= self.max_in_flight {
                return None;
            }
        }
        let complete = {
            let mut entry = self.in_flight.entry(key).or_insert_with(|| {
                (
                    pkt.frag_total,
                    pkt.address.clone(),
                    std::collections::BTreeMap::new(),
                    now,
                )
            });
            if entry.0 != pkt.frag_total {
                return None;
            }
            entry.2.insert(pkt.frag_id, pkt.payload);
            entry.2.len() == usize::from(entry.0)
        };
        if complete && let Some((_, (_, addr, parts, _))) = self.in_flight.remove(&key) {
            let total: usize = parts.values().map(Bytes::len).sum();
            let mut combined = BytesMut::with_capacity(total);
            for part in parts.into_values() {
                combined.put_slice(&part);
            }
            return Some((pkt.assoc_id, addr, combined.freeze()));
        }
        None
    }
}

type TuicUdpTx = tokio::sync::mpsc::Sender<(Bytes, Address)>;
type TuicUdpRx = tokio::sync::mpsc::Receiver<(Bytes, Address)>;

struct TuicSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    udp_sessions: std::sync::Arc<DashMap<u16, TuicUdpTx>>,
    udp_demux_task: tokio::task::JoinHandle<()>,
}

impl Drop for TuicSession {
    fn drop(&mut self) {
        self.udp_demux_task.abort();
    }
}

impl std::fmt::Debug for TuicSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicSession")
            .field("remote", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct TuicUdpPacketConn {
    conn: quinn::Connection,
    assoc_id: u16,
    next_pkt_id: std::sync::atomic::AtomicU16,
    assoc_table: std::sync::Arc<TuicUdpAssocTable>,
    rx: tokio::sync::Mutex<TuicUdpRx>,
    udp_sessions: std::sync::Arc<DashMap<u16, TuicUdpTx>>,
    local_addr: std::net::SocketAddr,
}

impl Drop for TuicUdpPacketConn {
    fn drop(&mut self) {
        self.udp_sessions.remove(&self.assoc_id);
        self.assoc_table.dissociate(self.assoc_id);
    }
}

impl TuicUdpPacketConn {
    fn new(
        conn: quinn::Connection,
        assoc_id: u16,
        assoc_table: std::sync::Arc<TuicUdpAssocTable>,
        rx: TuicUdpRx,
        udp_sessions: std::sync::Arc<DashMap<u16, TuicUdpTx>>,
    ) -> Self {
        let local_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
        );
        Self {
            conn,
            assoc_id,
            next_pkt_id: std::sync::atomic::AtomicU16::new(1),
            assoc_table,
            rx: tokio::sync::Mutex::new(rx),
            udp_sessions,
            local_addr,
        }
    }
}

impl zurvan_common::PacketConn for TuicUdpPacketConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> zurvan_common::BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (payload, address) = rx
                .recv()
                .await
                .ok_or(ZurvanError::Closed("TUIC UDP session closed"))?;
            let _ = self.assoc_table.touch(self.assoc_id);
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, address))
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a zurvan_common::Address,
    ) -> zurvan_common::BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            self.assoc_table.touch(self.assoc_id)?;
            let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let max_chunk = max_dgram.saturating_sub(64).max(128);
            let chunks: Vec<&[u8]> = if buf.is_empty() {
                vec![&[]]
            } else {
                buf.chunks(max_chunk).collect()
            };
            let frag_total = u8::try_from(chunks.len()).map_err(|_| {
                ZurvanError::Protocol("TUIC UDP payload requires >255 fragments".to_owned())
            })?;
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let pkt = TuicPacket {
                    assoc_id: self.assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id: idx as u8,
                    address: target.clone(),
                    payload: Bytes::copy_from_slice(chunk),
                };
                let wire = encode_tuic_packet(&pkt)?;
                self.conn
                    .send_datagram(wire)
                    .map_err(|e| ZurvanError::Protocol(format!("TUIC UDP send: {e}")))?;
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.udp_sessions.remove(&self.assoc_id);
            self.assoc_table.dissociate(self.assoc_id);
            if let Ok(mut uni) = self.conn.open_uni().await {
                let frame = encode_tuic_dissociate(self.assoc_id);
                let _ = uni.write_all(&frame).await;
                let _ = uni.finish();
            }
            Ok(())
        })
    }
}

#[derive(Debug)]
pub struct TuicOutbound {
    config: TuicOutboundConfig,
    insecure: bool,
    alpn: Vec<Vec<u8>>,
    session: tokio::sync::Mutex<Option<std::sync::Arc<TuicSession>>>,
    assoc_table: std::sync::Arc<TuicUdpAssocTable>,
    next_assoc_id: std::sync::atomic::AtomicU16,
}

impl TuicOutbound {
    pub fn new(config: TuicOutboundConfig) -> Self {
        Self {
            config,
            insecure: false,
            alpn: vec![b"h3".to_vec()],
            session: tokio::sync::Mutex::new(None),
            assoc_table: std::sync::Arc::new(TuicUdpAssocTable::new(1024, Duration::from_secs(60))),
            next_assoc_id: std::sync::atomic::AtomicU16::new(1),
        }
    }

    #[must_use]
    pub const fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<Vec<u8>>) -> Self {
        if !alpn.is_empty() {
            self.alpn = alpn;
        }
        self
    }

    async fn connect_fresh_session(&self) -> Result<std::sync::Arc<TuicSession>> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use zurvan_transport::{QuicCongestionControl, QuicOptions, bind_quic_client};

        let remote_addr =
            tokio::net::lookup_host((self.config.server.as_str(), self.config.server_port))
                .await?
                .next()
                .ok_or_else(|| {
                    ZurvanError::InvalidAddress(format!(
                        "failed to resolve TUIC server '{}:{}'",
                        self.config.server, self.config.server_port
                    ))
                })?;

        if self.insecure {
            tracing::warn!(
                tag = %self.config.tag,
                "TUIC insecure TLS mode requested; bind_quic_client does not yet expose skip-verify"
            );
        }
        let cc = match self
            .config
            .congestion_control
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("cubic") => QuicCongestionControl::Cubic,
            _ => QuicCongestionControl::Bbr,
        };
        let quic_opts = QuicOptions {
            congestion: cc,
            alpn: self.alpn.clone(),
            ..QuicOptions::default()
        };
        let bind_addr = if remote_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let endpoint = bind_quic_client(bind_addr, None, &quic_opts)?;
        let sni = if self.config.server_name.is_empty() {
            self.config.server.as_str()
        } else {
            self.config.server_name.as_str()
        };

        let connecting = endpoint
            .connect(remote_addr, sni)
            .map_err(|e| ZurvanError::Protocol(format!("TUIC QUIC connect: {e}")))?;
        let conn = tokio::time::timeout(self.config.connect_timeout, connecting)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "tuic quic handshake",
                duration: self.config.connect_timeout,
            })?
            .map_err(|e| ZurvanError::Protocol(format!("TUIC QUIC handshake: {e}")))?;

        let token =
            derive_tuic_exporter_token(&conn, &self.config.uuid, self.config.password.as_bytes())?;
        let auth_frame = encode_tuic_auth(&self.config.uuid, &token);
        let mut auth_uni = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC open_uni auth: {e}")))?;
        auth_uni
            .write_all(&auth_frame)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC write auth: {e}")))?;
        let _ = auth_uni.finish();

        let udp_sessions: std::sync::Arc<DashMap<u16, TuicUdpTx>> =
            std::sync::Arc::new(DashMap::new());
        let demux_sessions = std::sync::Arc::clone(&udp_sessions);
        let demux_conn = conn.clone();
        let udp_demux_task = tokio::spawn(async move {
            let reassembler = TuicUdpReassembler::new(256);
            while let Ok(raw) = demux_conn.read_datagram().await {
                let Ok(pkt) = decode_tuic_packet(&raw) else {
                    continue;
                };
                if let Some((aid, addr, payload)) = reassembler.push(pkt)
                    && let Some(tx) = demux_sessions.get(&aid)
                {
                    let _ = tx.try_send((payload, addr));
                }
            }
        });

        Ok(std::sync::Arc::new(TuicSession {
            _endpoint: endpoint,
            conn,
            udp_sessions,
            udp_demux_task,
        }))
    }

    async fn get_or_connect_session(&self) -> Result<(std::sync::Arc<TuicSession>, bool)> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard
            && existing.conn.close_reason().is_none()
        {
            return Ok((std::sync::Arc::clone(existing), true));
        }
        let fresh = self.connect_fresh_session().await?;
        *guard = Some(std::sync::Arc::clone(&fresh));
        drop(guard);
        Ok((fresh, false))
    }

    async fn invalidate_session(&self, failed: &std::sync::Arc<TuicSession>) {
        let mut guard = self.session.lock().await;
        if guard
            .as_ref()
            .is_some_and(|cur| std::sync::Arc::ptr_eq(cur, failed) || cur.conn.close_reason().is_some())
        {
            *guard = None;
        }
    }

    async fn open_tcp_on(
        session: &TuicSession,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (mut send, recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC open_bi connect: {e}")))?;
        let connect_hdr = encode_tuic_connect(&meta.destination)?;
        send.write_all(&connect_hdr)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC write connect: {e}")))?;
        Ok(Box::new(zurvan_transport::QuicBiStream::new(send, recv)))
    }

    async fn dial_tcp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (session, reused) = self.get_or_connect_session().await?;
        match Self::open_tcp_on(&session, meta).await {
            Ok(stream) => Ok(stream),
            Err(first_err) if reused => {
                self.invalidate_session(&session).await;
                let (fresh, _) = self.get_or_connect_session().await?;
                Self::open_tcp_on(&fresh, meta).await.map_err(|_| first_err)
            }
            Err(err) => {
                self.invalidate_session(&session).await;
                Err(err)
            }
        }
    }

    async fn dial_udp_inner(&self) -> Result<zurvan_common::BoxedPacketConn> {
        let (session, _) = self.get_or_connect_session().await?;
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        self.assoc_table.touch(assoc_id)?;
        let (tx, rx) = tokio::sync::mpsc::channel(128);
        session.udp_sessions.insert(assoc_id, tx);
        Ok(Box::new(TuicUdpPacketConn::new(
            session.conn.clone(),
            assoc_id,
            std::sync::Arc::clone(&self.assoc_table),
            rx,
            std::sync::Arc::clone(&session.udp_sessions),
        )))
    }
}

impl zurvan_common::Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move { self.dial_udp_inner().await })
    }
}
