use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as _};
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::{CancellationToken, PollSender};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::blake3_derive_key;
use zurvan_net::{UdpSocketFactory, UdpSocketOptions};

use crate::dns_tunnel::codec::{
    DnsRecordType, build_dns_query, build_dns_response, decode_query_name, encode_query_name,
    extract_dns_response_payload, max_upstream_payload_bytes, parse_dns_query,
};
use crate::dns_tunnel::resolver::ResolverPool;

const FLAG_DATA: u8 = 0x01;
const FLAG_ACK: u8 = 0x02;
const FLAG_POLL: u8 = 0x04;
const MASTER_HDR_LEN: usize = 7;
const MASTER_SALT_LEN: usize = 8;
const MASTER_SESSION_IDLE: Duration = Duration::from_secs(60);

#[inline]
const fn seq16_gt(a: u16, b: u16) -> bool {
    a.wrapping_sub(b).cast_signed() > 0
}

#[inline]
const fn seq16_ge(a: u16, b: u16) -> bool {
    a.wrapping_sub(b).cast_signed() >= 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MasterDnsEncryption {
    Xor,
    #[default]
    ChaCha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
}

impl MasterDnsEncryption {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" | "xor" => Ok(Self::Xor),
            "1" | "chacha20" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2" | "aes-128-gcm" | "aes128" => Ok(Self::Aes128Gcm),
            "3" | "5" | "aes-256-gcm" | "aes256" => Ok(Self::Aes256Gcm),
            other => Err(ZurvanError::Other(format!(
                "unsupported masterdns encryption '{other}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xor => "xor",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    fn overhead(self) -> usize {
        match self {
            Self::Xor => 0,
            Self::ChaCha20Poly1305 | Self::Aes128Gcm | Self::Aes256Gcm => 16,
        }
    }
}

#[derive(Clone)]
struct MasterCipher {
    mode: MasterDnsEncryption,
    key: [u8; 32],
    nonce_prefix: [u8; 4],
    nonce_counter: Arc<AtomicU32>,
}

impl MasterCipher {
    fn new(mode: MasterDnsEncryption, mkey: &str) -> Self {
        let key = blake3_derive_key("zurvan-masterdns-v1", mkey.as_bytes());
        let nonce_prefix: [u8; 4] = rand::random();
        Self {
            mode,
            key,
            nonce_prefix,
            nonce_counter: Arc::new(AtomicU32::new(1)),
        }
    }

    fn next_salt(&self) -> [u8; MASTER_SALT_LEN] {
        let mut salt = [0_u8; MASTER_SALT_LEN];
        salt[..4].copy_from_slice(&self.nonce_prefix);
        let ctr = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        salt[4..8].copy_from_slice(&ctr.to_be_bytes());
        salt
    }

    fn nonce_from_hdr(session_id: u8, seq: u16, dir: u8, salt: [u8; MASTER_SALT_LEN]) -> [u8; 12] {
        let mut n = [0_u8; 12];
        n[0] = dir;
        n[1] = session_id;
        n[2..4].copy_from_slice(&seq.to_be_bytes());
        n[4..12].copy_from_slice(&salt);
        n
    }

    fn xor_keystream(&self, nonce: &[u8; 12], data: &mut [u8]) {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"zurvan-masterdns-xor");
        hasher.update(nonce);
        let mut xof = hasher.finalize_xof();
        let mut ks = vec![0_u8; data.len()];
        xof.fill(&mut ks);
        for (b, k) in data.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }

    fn seal(&self, session_id: u8, seq: u16, dir: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        let salt = self.next_salt();
        let nonce = Self::nonce_from_hdr(session_id, seq, dir, salt);
        let body = match self.mode {
            MasterDnsEncryption::Xor => {
                let mut out = plaintext.to_vec();
                self.xor_keystream(&nonce, &mut out);
                out
            }
            MasterDnsEncryption::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| ZurvanError::Protocol("masterdns chacha key err".into()))?;
                c.encrypt((&nonce).into(), plaintext)
                    .map_err(|_| ZurvanError::Protocol("masterdns chacha seal err".into()))?
            }
            MasterDnsEncryption::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key[..16])
                    .map_err(|_| ZurvanError::Protocol("masterdns aes128 key err".into()))?;
                c.encrypt((&nonce).into(), plaintext)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes128 seal err".into()))?
            }
            MasterDnsEncryption::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes256 key err".into()))?;
                c.encrypt((&nonce).into(), plaintext)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes256 seal err".into()))?
            }
        };
        let mut out = Vec::with_capacity(MASTER_SALT_LEN + body.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn open(&self, session_id: u8, seq: u16, dir: u8, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        if ciphertext.len() < MASTER_SALT_LEN {
            return Err(ZurvanError::Protocol(
                "masterdns ciphertext truncated".into(),
            ));
        }
        let mut salt = [0_u8; MASTER_SALT_LEN];
        salt.copy_from_slice(&ciphertext[..MASTER_SALT_LEN]);
        let body = &ciphertext[MASTER_SALT_LEN..];
        let nonce = Self::nonce_from_hdr(session_id, seq, dir, salt);
        match self.mode {
            MasterDnsEncryption::Xor => {
                let mut out = body.to_vec();
                self.xor_keystream(&nonce, &mut out);
                Ok(out)
            }
            MasterDnsEncryption::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| ZurvanError::Protocol("masterdns chacha key err".into()))?;
                c.decrypt((&nonce).into(), body)
                    .map_err(|_| ZurvanError::Protocol("masterdns chacha auth failed".into()))
            }
            MasterDnsEncryption::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key[..16])
                    .map_err(|_| ZurvanError::Protocol("masterdns aes128 key err".into()))?;
                c.decrypt((&nonce).into(), body)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes128 auth failed".into()))
            }
            MasterDnsEncryption::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes256 key err".into()))?;
                c.decrypt((&nonce).into(), body)
                    .map_err(|_| ZurvanError::Protocol("masterdns aes256 auth failed".into()))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct MasterFrame {
    session_id: u8,
    flags: u8,
    seq: u16,
    ack: u16,
    payload: Bytes,
}

impl MasterFrame {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MASTER_HDR_LEN + self.payload.len());
        out.push(self.session_id);
        out.push(self.flags);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.push(self.payload.len() as u8);
        out.extend_from_slice(&self.payload);
        out
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < MASTER_HDR_LEN {
            return Err(ZurvanError::Protocol("truncated masterdns frame".into()));
        }
        let session_id = raw[0];
        let flags = raw[1];
        let seq = u16::from_be_bytes([raw[2], raw[3]]);
        let ack = u16::from_be_bytes([raw[4], raw[5]]);
        let len = usize::from(raw[6]);
        if raw.len() < MASTER_HDR_LEN + len {
            return Err(ZurvanError::Protocol("truncated masterdns payload".into()));
        }
        Ok(Self {
            session_id,
            flags,
            seq,
            ack,
            payload: Bytes::copy_from_slice(&raw[MASTER_HDR_LEN..MASTER_HDR_LEN + len]),
        })
    }
}

struct ArqEndpoint {
    session_id: u8,
    dir_send: u8,
    dir_recv: u8,
    cipher: MasterCipher,
    mss: usize,
    snd_nxt: u16,
    rcv_nxt: u16,
    snd_queue: VecDeque<Bytes>,
    in_flight: BTreeMap<u16, (Bytes, Instant)>,
    rcv_ooo: BTreeMap<u16, Bytes>,
    rto: Duration,
}

impl ArqEndpoint {
    fn new(session_id: u8, is_client: bool, cipher: MasterCipher, mss: usize) -> Self {
        Self {
            session_id,
            dir_send: u8::from(is_client),
            dir_recv: u8::from(!is_client),
            cipher,
            mss: mss.max(24),
            snd_nxt: 1,
            rcv_nxt: 1,
            snd_queue: VecDeque::new(),
            in_flight: BTreeMap::new(),
            rcv_ooo: BTreeMap::new(),
            rto: Duration::from_millis(60),
        }
    }

    fn can_enqueue(&self) -> bool {
        self.snd_queue.len() < 200
    }

    fn enqueue(&mut self, data: &[u8]) -> Result<()> {
        let chunks = data.len().div_ceil(self.mss);
        if self.snd_queue.len().saturating_add(chunks) > 256 {
            return Err(ZurvanError::LimitExceeded(
                "masterdns send queue full".into(),
            ));
        }
        for chunk in data.chunks(self.mss) {
            self.snd_queue.push_back(Bytes::copy_from_slice(chunk));
        }
        Ok(())
    }

    fn next_outgoing(&mut self) -> Result<Option<MasterFrame>> {
        let now = Instant::now();
        for (&seq, (plain, sent_at)) in &mut self.in_flight {
            if now.duration_since(*sent_at) >= self.rto {
                *sent_at = now;
                let enc = self
                    .cipher
                    .seal(self.session_id, seq, self.dir_send, plain)?;
                return Ok(Some(MasterFrame {
                    session_id: self.session_id,
                    flags: FLAG_DATA | FLAG_ACK,
                    seq,
                    ack: self.rcv_nxt.wrapping_sub(1),
                    payload: Bytes::from(enc),
                }));
            }
        }
        if self.in_flight.len() < 32
            && let Some(plain) = self.snd_queue.pop_front()
        {
            let seq = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            let enc = self
                .cipher
                .seal(self.session_id, seq, self.dir_send, &plain)?;
            self.in_flight.insert(seq, (plain, now));
            return Ok(Some(MasterFrame {
                session_id: self.session_id,
                flags: FLAG_DATA | FLAG_ACK,
                seq,
                ack: self.rcv_nxt.wrapping_sub(1),
                payload: Bytes::from(enc),
            }));
        }
        Ok(None)
    }

    fn make_poll(&self) -> MasterFrame {
        MasterFrame {
            session_id: self.session_id,
            flags: FLAG_POLL | FLAG_ACK,
            seq: 0,
            ack: self.rcv_nxt.wrapping_sub(1),
            payload: Bytes::new(),
        }
    }

    fn on_incoming(&mut self, frame: &MasterFrame) -> Result<Vec<Bytes>> {
        if (frame.flags & FLAG_ACK) != 0 {
            self.in_flight.retain(|&seq, _| seq16_gt(seq, frame.ack));
        }
        let mut delivered = Vec::new();
        if (frame.flags & FLAG_DATA) != 0 && !frame.payload.is_empty() {
            let plain =
                self.cipher
                    .open(self.session_id, frame.seq, self.dir_recv, &frame.payload)?;
            if seq16_ge(frame.seq, self.rcv_nxt) && self.rcv_ooo.len() < 256 {
                self.rcv_ooo.entry(frame.seq).or_insert(Bytes::from(plain));
            }
            while let Some(chunk) = self.rcv_ooo.remove(&self.rcv_nxt) {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                delivered.push(chunk);
            }
        }
        Ok(delivered)
    }
}

#[derive(Debug, Clone)]
pub struct MasterDnsConfig {
    pub domain: String,
    pub mkey: String,
    pub encryption: MasterDnsEncryption,
    pub max_qname_len: usize,
    pub edns_payload_size: u16,
    pub poll_interval: Duration,
}

impl MasterDnsConfig {
    pub fn new(domain: impl Into<String>, mkey: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            mkey: mkey.into(),
            encryption: MasterDnsEncryption::ChaCha20Poly1305,
            max_qname_len: 253,
            edns_payload_size: 1232,
            poll_interval: Duration::from_millis(20),
        }
    }
}

pub struct MasterDnsStream {
    app_rx: mpsc::Receiver<Bytes>,
    app_tx: PollSender<Bytes>,
    read_buf: BytesMut,
    cancel: CancellationToken,
}

impl std::fmt::Debug for MasterDnsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterDnsStream").finish()
    }
}

impl MasterDnsStream {
    pub fn connect(
        cfg: MasterDnsConfig,
        resolvers: Arc<ResolverPool>,
        parent_cancel: &CancellationToken,
    ) -> Self {
        let cancel = parent_cancel.child_token();
        let (app_out_tx, mut app_out_rx) = mpsc::channel::<Bytes>(256);
        let (app_in_tx, app_in_rx) = mpsc::channel::<Bytes>(256);

        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            let session_id: u8 = rand::thread_rng().gen_range(1..=254);
            let max_up = max_upstream_payload_bytes(&cfg.domain, cfg.max_qname_len);
            let mss = max_up
                .saturating_sub(MASTER_HDR_LEN + MASTER_SALT_LEN + cfg.encryption.overhead())
                .clamp(24, 180);
            let cipher = MasterCipher::new(cfg.encryption, &cfg.mkey);
            let mut arq = ArqEndpoint::new(session_id, true, cipher, mss);
            let tx_seq = AtomicU16::new(rand::thread_rng().r#gen());
            let mut ticker = tokio::time::interval(cfg.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => break,
                    maybe_app = app_out_rx.recv(), if arq.can_enqueue() => {
                        let Some(data) = maybe_app else { break; };
                        if let Err(err) = arq.enqueue(&data) {
                            tracing::warn!(error = %err, "masterdns client enqueue failed");
                            break;
                        }
                    }
                    _ = ticker.tick() => {}
                }

                let frame = match arq.next_outgoing() {
                    Ok(Some(f)) => f,
                    Ok(None) => arq.make_poll(),
                    Err(_) => continue,
                };
                let encoded = frame.encode();
                let Ok(qname) = encode_query_name(&encoded, &cfg.domain, cfg.max_qname_len, false)
                else {
                    continue;
                };
                let tx_id = tx_seq.fetch_add(1, Ordering::Relaxed);
                let Ok(query) =
                    build_dns_query(tx_id, &qname, DnsRecordType::Txt, cfg.edns_payload_size)
                else {
                    continue;
                };
                if let Ok(resp) = resolvers.exchange(&query).await
                    && let Ok((_, payload)) =
                        extract_dns_response_payload(&resp, DnsRecordType::Txt, &cfg.domain)
                    && !payload.is_empty()
                {
                    let mut idx = 0;
                    while idx + 2 <= payload.len() {
                        let flen = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                        idx += 2;
                        if idx + flen > payload.len() {
                            break;
                        }
                        if let Ok(in_frame) = MasterFrame::decode(&payload[idx..idx + flen])
                            && let Ok(chunks) = arq.on_incoming(&in_frame)
                        {
                            for ch in chunks {
                                if app_in_tx.send(ch).await.is_err() {
                                    task_cancel.cancel();
                                    break;
                                }
                            }
                        }
                        idx += flen;
                    }
                }
            }
        });

        Self {
            app_rx: app_in_rx,
            app_tx: PollSender::new(app_out_tx),
            read_buf: BytesMut::new(),
            cancel,
        }
    }
}

impl Drop for MasterDnsStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for MasterDnsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.app_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for MasterDnsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        match this.app_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "masterdns stream closed",
            ))),
            Poll::Ready(Ok(())) => {
                let slice = &buf[..buf.len().min(8192)];
                match this.app_tx.send_item(Bytes::copy_from_slice(slice)) {
                    Ok(()) => Poll::Ready(Ok(slice.len())),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "masterdns stream closed",
                    ))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.cancel.cancel();
        Poll::Ready(Ok(()))
    }
}

impl zurvan_common::ProxyStream for MasterDnsStream {}

struct ServerMasterSession {
    arq: Mutex<ArqEndpoint>,
    app_in_tx: mpsc::Sender<Bytes>,
    app_out_rx: Mutex<mpsc::Receiver<Bytes>>,
    last_activity: Mutex<Instant>,
}

pub struct MasterDnsServer {
    cfg: MasterDnsConfig,
    sessions: DashMap<u8, Arc<ServerMasterSession>>,
    accept_tx: mpsc::Sender<MasterDnsStream>,
    accept_rx: Mutex<mpsc::Receiver<MasterDnsStream>>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for MasterDnsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterDnsServer")
            .field("domain", &self.cfg.domain)
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl MasterDnsServer {
    pub fn new(cfg: MasterDnsConfig, parent_cancel: &CancellationToken) -> Arc<Self> {
        let (accept_tx, accept_rx) = mpsc::channel(64);
        Arc::new(Self {
            cfg,
            sessions: DashMap::new(),
            accept_tx,
            accept_rx: Mutex::new(accept_rx),
            cancel: parent_cancel.child_token(),
        })
    }

    pub async fn accept_stream(&self) -> Result<MasterDnsStream> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ZurvanError::Closed("masterdns server closed"))
    }

    pub async fn handle_dns_query(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        let parsed = parse_dns_query(raw_query)?;
        let decoded = decode_query_name(&parsed.qname, &self.cfg.domain)?;
        let frame = MasterFrame::decode(&decoded)?;
        let sid = frame.session_id;
        if sid == 0 {
            return Err(ZurvanError::Protocol(
                "invalid masterdns session_id 0".into(),
            ));
        }

        self.sessions.retain(|_, s| {
            let expired = s
                .last_activity
                .try_lock()
                .is_ok_and(|t| t.elapsed() >= MASTER_SESSION_IDLE);
            !expired && !s.app_in_tx.is_closed()
        });

        let sess = if let Some(existing) = self.sessions.get(&sid) {
            Arc::clone(existing.value())
        } else {
            if (frame.flags & FLAG_DATA) == 0 || frame.payload.is_empty() {
                return Err(ZurvanError::Protocol(
                    "unauthenticated masterdns frame for unknown session".into(),
                ));
            }
            let auth_cipher = MasterCipher::new(self.cfg.encryption, &self.cfg.mkey);
            auth_cipher.open(sid, frame.seq, 1, &frame.payload)?;
            if self.sessions.len() >= 254 {
                return Err(ZurvanError::LimitExceeded(
                    "masterdns max concurrent sessions reached".into(),
                ));
            }
            let (app_in_tx, app_in_rx) = mpsc::channel::<Bytes>(256);
            let (app_out_tx, app_out_rx) = mpsc::channel::<Bytes>(256);
            let arq = ArqEndpoint::new(sid, false, auth_cipher, 180);
            let s = Arc::new(ServerMasterSession {
                arq: Mutex::new(arq),
                app_in_tx,
                app_out_rx: Mutex::new(app_out_rx),
                last_activity: Mutex::new(Instant::now()),
            });
            self.sessions.insert(sid, Arc::clone(&s));
            let stream = MasterDnsStream {
                app_rx: app_in_rx,
                app_tx: PollSender::new(app_out_tx),
                read_buf: BytesMut::new(),
                cancel: self.cancel.child_token(),
            };
            if self.accept_tx.try_send(stream).is_err() {
                self.sessions.remove(&sid);
                return Err(ZurvanError::LimitExceeded(
                    "masterdns accept queue full".into(),
                ));
            }
            s
        };

        *sess.last_activity.lock().await = Instant::now();
        let mut arq = sess.arq.lock().await;
        match arq.on_incoming(&frame) {
            Ok(chunks) => {
                for ch in chunks {
                    if let Err(err) = sess.app_in_tx.try_send(ch) {
                        tracing::warn!(session_id = sid, error = %err, "masterdns server uplink queue drop");
                    }
                }
            }
            Err(err) => {
                tracing::warn!(session_id = sid, error = %err, "masterdns incoming frame rejected");
                return Err(err);
            }
        }
        {
            let mut rx = sess.app_out_rx.lock().await;
            while arq.can_enqueue() {
                match rx.try_recv() {
                    Ok(data) => {
                        if let Err(err) = arq.enqueue(&data) {
                            tracing::warn!(session_id = sid, error = %err, "masterdns server enqueue failed");
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let mut resp_buf = BytesMut::with_capacity(900);
        for _ in 0..4 {
            let out_frame = match arq.next_outgoing()? {
                Some(f) => f,
                None if resp_buf.is_empty() => arq.make_poll(),
                None => break,
            };
            let enc = out_frame.encode();
            if resp_buf.len() + 2 + enc.len() > 950 {
                break;
            }
            resp_buf.put_u16(enc.len() as u16);
            resp_buf.extend_from_slice(&enc);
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
