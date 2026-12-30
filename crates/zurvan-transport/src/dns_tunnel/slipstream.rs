use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, UdpPoller};
use rand::Rng as _;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use zurvan_common::{Result, ZurvanError};
use zurvan_net::{UdpSocketFactory, UdpSocketOptions};
use zurvan_tls::{SniCertResolver, load_certified_key_from_pem};

use crate::dns_tunnel::codec::{
    DnsRecordType, build_dns_query, build_dns_response, decode_query_name, encode_query_name,
    extract_dns_response_payload, max_upstream_payload_bytes, parse_dns_query,
};
use crate::dns_tunnel::resolver::ResolverPool;
use crate::quic::{QuicBiStream, QuicOptions, build_transport_config};

pub const SLIPSTREAM_DEFAULT_ALPN: &str = "picoquic_sample";

const SLIPSTREAM_MAX_PEERS: usize = 1024;
const SLIPSTREAM_PEER_IDLE_SECS: u64 = 60;
const FRAG_SINGLE: u8 = 0x00;
const FRAG_MULTI: u8 = 0x01;
const FRAG_POLL: u8 = 0x02;

#[inline]
const fn cid_to_peer_addr(cid: u16) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 1, (cid >> 8) as u8, (cid & 0xff) as u8)),
        40_000,
    )
}

#[inline]
fn peer_addr_to_cid(addr: SocketAddr) -> Option<u16> {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if oct[0] == 127 && oct[1] == 1 {
                Some((u16::from(oct[2]) << 8) | u16::from(oct[3]))
            } else {
                None
            }
        }
        IpAddr::V6(_) => None,
    }
}

struct SlipstreamPeerState {
    queue: Mutex<VecDeque<Bytes>>,
    down_notify: tokio::sync::Notify,
    msg_seq: AtomicU8,
    last_activity_secs: AtomicU64,
}

impl SlipstreamPeerState {
    fn new(now_secs: u64) -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(64)),
            down_notify: tokio::sync::Notify::new(),
            msg_seq: AtomicU8::new(1),
            last_activity_secs: AtomicU64::new(now_secs),
        }
    }

    fn touch(&self, now_secs: u64) {
        self.last_activity_secs.store(now_secs, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct FragEntry {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    created: Instant,
}

#[derive(Debug, Default)]
struct DatagramReassembler {
    entries: HashMap<(u16, u8), FragEntry>,
}

impl DatagramReassembler {
    fn push(&mut self, peer_id: u16, raw: &[u8]) -> Option<Vec<u8>> {
        if self.entries.len() > 256 {
            let now = Instant::now();
            self.entries
                .retain(|_, v| now.duration_since(v.created) < Duration::from_secs(5));
        }
        if raw.is_empty() {
            return None;
        }
        match raw[0] {
            FRAG_SINGLE => Some(raw[1..].to_vec()),
            FRAG_MULTI => {
                if raw.len() < 4 {
                    return None;
                }
                let msg_id = raw[1];
                let idx = raw[2];
                let total = raw[3];
                if total == 0 || idx >= total || total > 32 {
                    return None;
                }
                let entry = self
                    .entries
                    .entry((peer_id, msg_id))
                    .or_insert_with(|| FragEntry {
                        total,
                        parts: vec![None; usize::from(total)],
                        created: Instant::now(),
                    });
                if entry.total != total {
                    return None;
                }
                entry.parts[usize::from(idx)] = Some(raw[4..].to_vec());
                if entry.parts.iter().all(Option::is_some) {
                    let done = self.entries.remove(&(peer_id, msg_id))?;
                    let mut out = Vec::new();
                    for part in done.parts.into_iter().flatten() {
                        out.extend_from_slice(&part);
                    }
                    Some(out)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

fn fragment_datagram(msg_id: u8, datagram: &[u8], max_chunk: usize) -> Result<Vec<Vec<u8>>> {
    let payload_cap = max_chunk.saturating_sub(4).max(32);
    if datagram.len() < max_chunk {
        let mut out = Vec::with_capacity(1 + datagram.len());
        out.push(FRAG_SINGLE);
        out.extend_from_slice(datagram);
        return Ok(vec![out]);
    }
    let chunks: Vec<&[u8]> = datagram.chunks(payload_cap).collect();
    if chunks.len() > 32 {
        return Err(ZurvanError::LimitExceeded(format!(
            "slipstream datagram requires {} fragments (max 32)",
            chunks.len()
        )));
    }
    let total = chunks.len() as u8;
    let mut frames = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut f = Vec::with_capacity(4 + chunk.len());
        f.push(FRAG_MULTI);
        f.push(msg_id);
        f.push(idx as u8);
        f.push(total);
        f.extend_from_slice(chunk);
        frames.push(f);
    }
    Ok(frames)
}

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
struct ChannelUdpSocket {
    local: SocketAddr,
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
    rx: StdMutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
}

impl ChannelUdpSocket {
    fn new(
        local: SocketAddr,
        tx: mpsc::Sender<(SocketAddr, Bytes)>,
        rx: mpsc::Receiver<(SocketAddr, Bytes)>,
    ) -> Self {
        Self {
            local,
            tx,
            rx: StdMutex::new(rx),
        }
    }
}

impl AsyncUdpSocket for ChannelUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let data = Bytes::copy_from_slice(transmit.contents);
        let _ = self.tx.try_send((transmit.destination, data));
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Ok(mut rx) = self.rx.lock() else {
            return Poll::Ready(Err(io::Error::other("dns quic socket lock poisoned")));
        };
        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "dns quic socket closed",
            ))),
            Poll::Ready(Some((addr, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                meta[0] = RecvMeta {
                    addr,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: Some(self.local.ip()),
                };
                Poll::Ready(Ok(1))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct SlipstreamClientConfig {
    pub domain: String,
    pub sni: String,
    pub alpn: String,
    pub cert_pem: Option<String>,
    pub edns_payload_size: u16,
    pub max_qname_len: usize,
    pub poll_interval: Duration,
}

impl SlipstreamClientConfig {
    #[allow(clippy::too_many_lines)]
    pub fn new(domain: impl Into<String>) -> Self {
        let dom = domain.into();
        Self {
            sni: dom.clone(),
            domain: dom,
            alpn: SLIPSTREAM_DEFAULT_ALPN.to_owned(),
            cert_pem: None,
            edns_payload_size: 1232,
            max_qname_len: 253,
            poll_interval: Duration::from_millis(20),
        }
    }
}

pub struct SlipstreamClient {
    conn: quinn::Connection,
    cancel: CancellationToken,
}

impl Debug for SlipstreamClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlipstreamClient").finish()
    }
}

impl SlipstreamClient {
    #[allow(clippy::too_many_lines)]
    pub async fn connect(
        cfg: SlipstreamClientConfig,
        resolvers: Arc<ResolverPool>,
        parent_cancel: &CancellationToken,
    ) -> Result<Self> {
        let cancel = parent_cancel.child_token();
        let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Bytes)>(256);
        let (in_tx, in_rx) = mpsc::channel::<(SocketAddr, Bytes)>(256);

        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);
        let sock = Arc::new(ChannelUdpSocket::new(local_addr, out_tx, in_rx));

        let client_id: u16 = rand::thread_rng().r#gen();
        let msg_seq = Arc::new(AtomicU8::new(1));
        let tx_seq = Arc::new(AtomicU16::new(rand::thread_rng().r#gen()));

        let io_cancel = cancel.clone();
        let domain = cfg.domain.clone();
        let max_qname = cfg.max_qname_len;
        let edns = cfg.edns_payload_size;
        let poll_interval = cfg.poll_interval;

        tokio::spawn(async move {
            let max_up = max_upstream_payload_bytes(&domain, max_qname)
                .saturating_sub(2)
                .max(40);
            let mut reasm = DatagramReassembler::default();
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let maybe_dgram = tokio::select! {
                    biased;
                    () = io_cancel.cancelled() => break,
                    pkt = out_rx.recv() => match pkt {
                        Some((_, d)) => Some(d),
                        None => break,
                    },
                    _ = ticker.tick() => None,
                };

                let frames = if let Some(dgram) = maybe_dgram {
                    let mid = msg_seq.fetch_add(1, Ordering::Relaxed);
                    match fragment_datagram(mid, &dgram, max_up) {
                        Ok(f) => f,
                        Err(err) => {
                            tracing::warn!(error = %err, "slipstream client datagram too large");
                            continue;
                        }
                    }
                } else {
                    let mut p = Vec::with_capacity(5);
                    p.push(FRAG_POLL);
                    let nonce: u32 = rand::thread_rng().r#gen();
                    p.extend_from_slice(&nonce.to_be_bytes());
                    vec![p]
                };

                for frame in frames {
                    let mut wire = Vec::with_capacity(2 + frame.len());
                    wire.extend_from_slice(&client_id.to_be_bytes());
                    wire.extend_from_slice(&frame);
                    let Ok(qname) = encode_query_name(&wire, &domain, max_qname, false) else {
                        continue;
                    };
                    let tx_id = tx_seq.fetch_add(1, Ordering::Relaxed);
                    let Ok(query) = build_dns_query(tx_id, &qname, DnsRecordType::Txt, edns) else {
                        continue;
                    };
                    if let Ok(resp) = resolvers.exchange(&query).await
                        && let Ok((_, payload)) =
                            extract_dns_response_payload(&resp, DnsRecordType::Txt, &domain)
                    {
                        let mut idx = 0;
                        while idx + 2 <= payload.len() {
                            let flen =
                                u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                            idx += 2;
                            if idx + flen > payload.len() {
                                break;
                            }
                            if let Some(full) = reasm.push(0, &payload[idx..idx + flen])
                                && in_tx.send((peer_addr, Bytes::from(full))).await.is_err()
                            {
                                io_cancel.cancel();
                                break;
                            }
                            idx += flen;
                        }
                    }
                }
            }
        });

        let opts = QuicOptions {
            alpn: vec![cfg.alpn.into_bytes()],
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(5)),
            ..QuicOptions::default()
        };

        let tls_cfg = build_slipstream_client_tls(cfg.cert_pem.as_deref(), &opts.alpn)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ZurvanError::Protocol(format!("slipstream quic tls error: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_transport_config(&opts)?);

        let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let mut ep =
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, sock, runtime)
                .map_err(|e| ZurvanError::Protocol(format!("slipstream endpoint error: {e}")))?;
        ep.set_default_client_config(client_cfg);

        let conn = ep
            .connect(peer_addr, &cfg.sni)
            .map_err(|e| ZurvanError::Protocol(format!("slipstream connect error: {e}")))?
            .await
            .map_err(|e| ZurvanError::Protocol(format!("slipstream handshake error: {e}")))?;

        Ok(Self { conn, cancel })
    }

    pub async fn open_stream(&self) -> Result<QuicBiStream> {
        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("slipstream open_bi error: {e}")))?;
        Ok(QuicBiStream::new(send, recv))
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"closed");
        self.cancel.cancel();
    }
}

fn build_slipstream_client_tls(
    cert_pem: Option<&str>,
    alpn: &[Vec<u8>],
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = cert_pem {
        let mut cursor = io::Cursor::new(pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut cursor)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| ZurvanError::Protocol(format!("slipstream cert pem error: {e}")))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| ZurvanError::Protocol(format!("slipstream root add error: {e}")))?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = zurvan_tls::pq_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ZurvanError::Protocol(format!("slipstream tls13 error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.to_vec();
    Ok(cfg)
}

#[derive(Debug, Clone)]
pub struct SlipstreamServerConfig {
    pub domain: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub alpn: String,
    pub max_response_bytes: usize,
}

impl SlipstreamServerConfig {
    #[allow(clippy::too_many_lines)]
    pub fn new(
        domain: impl Into<String>,
        cert_pem: impl Into<String>,
        key_pem: impl Into<String>,
    ) -> Self {
        Self {
            domain: domain.into(),
            cert_pem: cert_pem.into(),
            key_pem: key_pem.into(),
            alpn: SLIPSTREAM_DEFAULT_ALPN.to_owned(),
            max_response_bytes: 1100,
        }
    }
}

pub struct SlipstreamServer {
    cfg: SlipstreamServerConfig,
    in_tx: mpsc::Sender<(SocketAddr, Bytes)>,
    down_queues: Arc<dashmap::DashMap<u16, Arc<SlipstreamPeerState>>>,
    epoch: Instant,
    reassembler: Mutex<DatagramReassembler>,
    accept_rx: Mutex<mpsc::Receiver<QuicBiStream>>,
    cancel: CancellationToken,
}

impl Debug for SlipstreamServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlipstreamServer")
            .field("domain", &self.cfg.domain)
            .finish_non_exhaustive()
    }
}

impl SlipstreamServer {
    #[allow(clippy::too_many_lines)]
    pub fn new(
        cfg: SlipstreamServerConfig,
        parent_cancel: &CancellationToken,
    ) -> Result<Arc<Self>> {
        let cancel = parent_cancel.child_token();
        let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Bytes)>(256);
        let (in_tx, in_rx) = mpsc::channel::<(SocketAddr, Bytes)>(256);
        let (accept_tx, accept_rx) = mpsc::channel::<QuicBiStream>(128);
        let down_queues: Arc<dashmap::DashMap<u16, Arc<SlipstreamPeerState>>> =
            Arc::new(dashmap::DashMap::new());
        let epoch = Instant::now();

        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);
        let sock = Arc::new(ChannelUdpSocket::new(local_addr, out_tx, in_rx));

        let ck = load_certified_key_from_pem(cfg.cert_pem.as_bytes(), cfg.key_pem.as_bytes())?;
        let resolver = SniCertResolver::new(Some(ck), HashMap::new());
        let opts = QuicOptions {
            alpn: vec![cfg.alpn.clone().into_bytes()],
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(5)),
            ..QuicOptions::default()
        };

        let provider = zurvan_tls::pq_crypto_provider();
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ZurvanError::Protocol(format!("slipstream server tls13 error: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols.clone_from(&opts.alpn);
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| ZurvanError::Protocol(format!("slipstream server quic tls error: {e}")))?;
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        srv_cfg.transport_config(build_transport_config(&opts)?);

        let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(srv_cfg),
            sock,
            runtime,
        )
        .map_err(|e| ZurvanError::Protocol(format!("slipstream server ep error: {e}")))?;

        let dq_ref = Arc::clone(&down_queues);
        let dq_cancel = cancel.clone();
        let max_frag_cap = cfg.max_response_bytes.min(1100).saturating_sub(2);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = dq_cancel.cancelled() => break,
                    maybe = out_rx.recv() => {
                        let Some((peer, data)) = maybe else { break; };
                        let Some(cid) = peer_addr_to_cid(peer) else {
                            continue;
                        };
                        let now_secs = epoch.elapsed().as_secs();
                        let state = dq_ref
                            .entry(cid)
                            .or_insert_with(|| Arc::new(SlipstreamPeerState::new(now_secs)))
                            .clone();
                        state.touch(now_secs);
                        let mid = state.msg_seq.fetch_add(1, Ordering::Relaxed);
                        let frags = match fragment_datagram(mid, &data, max_frag_cap) {
                            Ok(f) => f,
                            Err(err) => {
                                tracing::warn!(cid, error = %err, "slipstream server datagram too large");
                                continue;
                            }
                        };
                        let mut guard = state.queue.lock().await;
                        for frag in frags {
                            if guard.len() < 512 {
                                guard.push_back(Bytes::from(frag));
                            }
                        }
                        drop(guard);
                        state.down_notify.notify_waiters();
                    }
                }
            }
        });

        let acc_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = acc_cancel.cancelled() => break,
                    incoming = ep.accept() => {
                        let Some(inc) = incoming else { break; };
                        let tx = accept_tx.clone();
                        let c_cancel = acc_cancel.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = inc.await else { return; };
                            loop {
                                tokio::select! {
                                    biased;
                                    () = c_cancel.cancelled() => break,
                                    bi = conn.accept_bi() => {
                                        match bi {
                                            Ok((send, recv)) => {
                                                if tx.send(QuicBiStream::new(send, recv)).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            cfg,
            in_tx,
            down_queues,
            epoch,
            reassembler: Mutex::new(DatagramReassembler::default()),
            accept_rx: Mutex::new(accept_rx),
            cancel,
        }))
    }

    pub async fn accept_stream(&self) -> Result<QuicBiStream> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ZurvanError::Closed("slipstream server closed"))
    }

    pub async fn handle_dns_query(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        let parsed = parse_dns_query(raw_query)?;
        let decoded = decode_query_name(&parsed.qname, &self.cfg.domain)?;
        if decoded.len() < 3 {
            return Err(ZurvanError::Protocol("truncated slipstream query".into()));
        }
        let cid = u16::from_be_bytes([decoded[0], decoded[1]]);
        let frame_kind = decoded[2];
        let peer_addr = cid_to_peer_addr(cid);
        let now_secs = self.epoch.elapsed().as_secs();

        self.down_queues.retain(|_, st| {
            let last = st.last_activity_secs.load(Ordering::Relaxed);
            now_secs.saturating_sub(last) < SLIPSTREAM_PEER_IDLE_SECS
        });

        let state = if let Some(existing) = self.down_queues.get(&cid) {
            let st = Arc::clone(existing.value());
            st.touch(now_secs);
            st
        } else {
            if frame_kind != FRAG_SINGLE && frame_kind != FRAG_MULTI {
                return build_dns_response(&parsed, DnsRecordType::Txt, &self.cfg.domain, &[]);
            }
            if self.down_queues.len() >= SLIPSTREAM_MAX_PEERS {
                return Err(ZurvanError::LimitExceeded(
                    "slipstream server max concurrent peers reached".into(),
                ));
            }
            let st = Arc::new(SlipstreamPeerState::new(now_secs));
            self.down_queues.insert(cid, Arc::clone(&st));
            st
        };

        let mut pushed_full = false;
        if let Some(full) = self.reassembler.lock().await.push(cid, &decoded[2..]) {
            pushed_full = true;
            if let Err(err) = self.in_tx.try_send((peer_addr, Bytes::from(full))) {
                tracing::warn!(cid, error = %err, "slipstream server in_tx drop");
            }
        }

        if pushed_full && state.queue.lock().await.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(25),
                state.down_notify.notified(),
            )
            .await;
        }

        let cap = self.cfg.max_response_bytes.min(1100);
        let mut resp_buf = BytesMut::with_capacity(cap);
        {
            let mut guard = state.queue.lock().await;
            while let Some(front) = guard.front() {
                if resp_buf.len() + 2 + front.len() > cap {
                    break;
                }
                if let Some(frag) = guard.pop_front() {
                    resp_buf.put_u16(frag.len() as u16);
                    resp_buf.extend_from_slice(&frag);
                }
            }
        }

        build_dns_response(&parsed, DnsRecordType::Txt, &self.cfg.domain, &resp_buf)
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
        Ok(())
    }
}
