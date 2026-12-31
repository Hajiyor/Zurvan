use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Outbound, PacketConn, ProxyStream,
    Result, SessionMeta, ZurvanError,
};
use zurvan_crypto::{
    AeadAlgorithm, AeadCipher, SecretKey, X25519Keypair, blake2s_256, constant_time_eq,
};

pub const WG_TYPE_HANDSHAKE_INIT: u32 = 1;
pub const WG_TYPE_HANDSHAKE_RESP: u32 = 2;
pub const WG_TYPE_COOKIE_REPLY: u32 = 3;
pub const WG_TYPE_TRANSPORT_DATA: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmneziaWgConfig {
    pub jc: usize,

    pub jmin: usize,

    pub jmax: usize,

    pub s1: usize,

    pub s2: usize,

    pub h1: u32,

    pub h2: u32,

    pub h3: u32,

    pub h4: u32,
}

impl Default for AmneziaWgConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            h1: WG_TYPE_HANDSHAKE_INIT,
            h2: WG_TYPE_HANDSHAKE_RESP,
            h3: WG_TYPE_COOKIE_REPLY,
            h4: WG_TYPE_TRANSPORT_DATA,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WireGuardPeerConfig {
    pub private_key: SecretKey<32>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<SecretKey<32>>,

    pub reserved: [u8; 3],
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub amnezia: Option<AmneziaWgConfig>,
}

pub fn apply_warp_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 && reserved != [0, 0, 0] {
        packet[1..4].copy_from_slice(&reserved);
    }
}

pub fn strip_warp_reserved(packet: &mut [u8]) {
    if packet.len() >= 4 {
        packet[1..4].fill(0);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AmneziaWgObfuscator {
    config: AmneziaWgConfig,
}

impl AmneziaWgObfuscator {
    pub fn new(config: AmneziaWgConfig) -> Result<Self> {
        let headers = [config.h1, config.h2, config.h3, config.h4];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                if headers[i] == headers[j] {
                    return Err(ZurvanError::Protocol(
                        "AmneziaWG H1..H4 packet type headers must all be distinct".to_owned(),
                    ));
                }
            }
        }
        if config.jmax < config.jmin {
            return Err(ZurvanError::Protocol(
                "AmneziaWG Jmax must be >= Jmin".to_owned(),
            ));
        }
        Ok(Self { config })
    }

    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(self.config.jc);
        let lo = self.config.jmin.max(1);
        let hi = self.config.jmax.max(lo);
        for _ in 0..self.config.jc {
            let len = rng.gen_range(lo..=hi);
            let mut pkt = vec![0_u8; len];
            rng.fill_bytes(&mut pkt);
            out.push(pkt);
        }
        out
    }

    pub fn obfuscate_outbound(&self, wg_packet: &[u8]) -> Result<Vec<u8>> {
        if wg_packet.len() < 4 {
            return Err(ZurvanError::Protocol(
                "WireGuard packet shorter than 4 bytes".to_owned(),
            ));
        }
        let wg_type = u32::from_le_bytes([wg_packet[0], wg_packet[1], wg_packet[2], wg_packet[3]]);
        let (custom_hdr, pad_len) = match wg_type {
            WG_TYPE_HANDSHAKE_INIT => (self.config.h1, self.config.s1),
            WG_TYPE_HANDSHAKE_RESP => (self.config.h2, self.config.s2),
            WG_TYPE_COOKIE_REPLY => (self.config.h3, 0),
            WG_TYPE_TRANSPORT_DATA => (self.config.h4, 0),
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unrecognized WireGuard packet type: {other}"
                )));
            }
        };

        let mut out = Vec::with_capacity(pad_len + wg_packet.len());
        if pad_len > 0 {
            out.resize(pad_len, 0);
            rand::thread_rng().fill_bytes(&mut out[..pad_len]);
        }
        out.extend_from_slice(&custom_hdr.to_le_bytes());
        out.extend_from_slice(&wg_packet[4..]);
        Ok(out)
    }

    pub fn deobfuscate_inbound(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() >= 4 {
            let hdr0 = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
            if hdr0 == self.config.h4 {
                return Some(replace_header(wire, WG_TYPE_TRANSPORT_DATA));
            }
            if hdr0 == self.config.h3 {
                return Some(replace_header(wire, WG_TYPE_COOKIE_REPLY));
            }
        }

        if wire.len() >= self.config.s1 + 4 {
            let off = self.config.s1;
            let hdr = u32::from_le_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
            if hdr == self.config.h1 {
                return Some(replace_header(&wire[off..], WG_TYPE_HANDSHAKE_INIT));
            }
        }

        if wire.len() >= self.config.s2 + 4 {
            let off = self.config.s2;
            let hdr = u32::from_le_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
            if hdr == self.config.h2 {
                return Some(replace_header(&wire[off..], WG_TYPE_HANDSHAKE_RESP));
            }
        }

        None
    }
}

fn replace_header(slice: &[u8], standard_type: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(slice.len());
    out.extend_from_slice(&standard_type.to_le_bytes());
    out.extend_from_slice(&slice[4..]);
    out
}

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";

fn wg_hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a);
    buf.extend_from_slice(b);
    blake2s_256(&buf)
}

fn wg_hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0_u8; 64];
    if key.len() > 64 {
        let h = blake2s_256(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = wg_hash2(&ipad, data);
    wg_hash2(&opad, &inner)
}

fn wg_kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = wg_hmac_blake2s(key, input);
    wg_hmac_blake2s(&t0, &[0x01])
}

fn wg_kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = wg_hmac_blake2s(key, input);
    let t1 = wg_hmac_blake2s(&t0, &[0x01]);
    let mut t2_in = [0_u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = wg_hmac_blake2s(&t0, &t2_in);
    (t1, t2)
}

fn wg_kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = wg_hmac_blake2s(key, input);
    let t1 = wg_hmac_blake2s(&t0, &[0x01]);
    let mut t2_in = [0_u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = wg_hmac_blake2s(&t0, &t2_in);
    let mut t3_in = [0_u8; 33];
    t3_in[..32].copy_from_slice(&t2);
    t3_in[32] = 0x03;
    let t3 = wg_hmac_blake2s(&t0, &t3_in);
    (t1, t2, t3)
}

fn wg_aead_encrypt(key: &[u8; 32], counter: u64, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, key)?;
    let mut nonce = [0_u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = plain.to_vec();
    cipher.encrypt_in_place(&nonce, aad, &mut buf)?;
    Ok(buf)
}

fn wg_aead_decrypt(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, key)?;
    let mut nonce = [0_u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = ct.to_vec();
    cipher.decrypt_in_place(&nonce, aad, &mut buf)?;
    Ok(buf)
}

fn wg_mac1(peer_pub: &[u8; 32], prefix: &[u8]) -> [u8; 16] {
    let mac_key = wg_hash2(WG_LABEL_MAC1, peer_pub);
    let full = wg_hmac_blake2s(&mac_key, prefix);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = dur.subsec_nanos();
    let mut out = [0_u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

const WG_REPLAY_WINDOW_SIZE: u64 = 2048;
const WG_REPLAY_BITMAP_WORDS: usize = 32;

#[derive(Debug)]
struct WgReplayWindow {
    last: u64,
    initialized: bool,
    bitmap: [u64; WG_REPLAY_BITMAP_WORDS],
}

impl WgReplayWindow {
    const fn new() -> Self {
        Self {
            last: 0,
            initialized: false,
            bitmap: [0; WG_REPLAY_BITMAP_WORDS],
        }
    }

    fn is_acceptable(&self, counter: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if counter > self.last {
            return true;
        }
        let diff = self.last.saturating_sub(counter);
        if diff >= WG_REPLAY_WINDOW_SIZE {
            return false;
        }
        let word_idx = (diff / 64) as usize;
        let bit_idx = diff % 64;
        (self.bitmap[word_idx] & (1_u64 << bit_idx)) == 0
    }

    fn mark_seen(&mut self, counter: u64) {
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            self.bitmap = [0; WG_REPLAY_BITMAP_WORDS];
            self.bitmap[0] = 1;
            return;
        }
        if counter > self.last {
            let shift = counter.saturating_sub(self.last);
            if shift >= WG_REPLAY_WINDOW_SIZE {
                self.bitmap = [0; WG_REPLAY_BITMAP_WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = shift % 64;
                for i in (0..WG_REPLAY_BITMAP_WORDS).rev() {
                    let src_idx = i.checked_sub(word_shift);
                    let mut val = src_idx.map_or(0, |s| self.bitmap[s] << bit_shift);
                    if bit_shift > 0
                        && let Some(prev_s) = src_idx.and_then(|s| s.checked_sub(1))
                    {
                        val |= self.bitmap[prev_s] >> (64 - bit_shift);
                    }
                    self.bitmap[i] = val;
                }
            }
            self.last = counter;
            self.bitmap[0] |= 1;
        } else {
            let diff = self.last.saturating_sub(counter);
            if diff < WG_REPLAY_WINDOW_SIZE {
                let word_idx = (diff / 64) as usize;
                let bit_idx = diff % 64;
                self.bitmap[word_idx] |= 1_u64 << bit_idx;
            }
        }
    }
}

#[derive(Debug)]
pub struct WgTransportSession {
    send_key: SecretKey<32>,
    recv_key: SecretKey<32>,
    sender_index: u32,
    receiver_index: u32,
    tx_counter: AtomicU64,
    replay_window: std::sync::Mutex<WgReplayWindow>,
    reserved: [u8; 3],
    obfs: Option<AmneziaWgObfuscator>,
}

impl WgTransportSession {
    pub fn encrypt_transport_packet(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let counter = self.tx_counter.fetch_add(1, Ordering::Relaxed);
        let padded_len = (payload.len() + 15) & !15;
        let mut padded = vec![0_u8; padded_len];
        padded[..payload.len()].copy_from_slice(payload);
        let ct = wg_aead_encrypt(self.send_key.as_bytes(), counter, &padded, &[])?;
        let mut pkt = Vec::with_capacity(16 + ct.len());
        pkt.extend_from_slice(&WG_TYPE_TRANSPORT_DATA.to_le_bytes());
        pkt.extend_from_slice(&self.receiver_index.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&ct);
        if let Some(obfs) = &self.obfs {
            obfs.obfuscate_outbound(&pkt)
        } else {
            apply_warp_reserved(&mut pkt, self.reserved);
            Ok(pkt)
        }
    }

    pub fn decrypt_transport_packet(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let mut standard = if let Some(obfs) = &self.obfs {
            obfs.deobfuscate_inbound(wire)
                .ok_or_else(|| ZurvanError::Protocol("AmneziaWG deobfuscation failed".into()))?
        } else {
            let mut copy = wire.to_vec();
            strip_warp_reserved(&mut copy);
            copy
        };
        if standard.len() < 32 {
            return Err(ZurvanError::Protocol(
                "truncated WireGuard data packet".into(),
            ));
        }
        let pkt_type = u32::from_le_bytes([standard[0], standard[1], standard[2], standard[3]]);
        if pkt_type != WG_TYPE_TRANSPORT_DATA {
            return Err(ZurvanError::Protocol(format!(
                "unexpected WireGuard transport packet type: {pkt_type}"
            )));
        }
        let recv_idx = u32::from_le_bytes([standard[4], standard[5], standard[6], standard[7]]);
        if recv_idx != self.sender_index {
            return Err(ZurvanError::Protocol(
                "WireGuard receiver index mismatch".into(),
            ));
        }
        let counter = u64::from_le_bytes([
            standard[8],
            standard[9],
            standard[10],
            standard[11],
            standard[12],
            standard[13],
            standard[14],
            standard[15],
        ]);
        if let Ok(guard) = self.replay_window.lock()
            && !guard.is_acceptable(counter)
        {
            return Err(ZurvanError::Protocol(
                "WireGuard replay window exceeded".into(),
            ));
        }
        let plain = wg_aead_decrypt(self.recv_key.as_bytes(), counter, &standard[16..], &[])?;
        if let Ok(mut guard) = self.replay_window.lock() {
            if !guard.is_acceptable(counter) {
                return Err(ZurvanError::Protocol("WireGuard replay detected".into()));
            }
            guard.mark_seen(counter);
        }
        standard.fill(0);
        Ok(plain)
    }

    pub const fn sender_index(&self) -> u32 {
        self.sender_index
    }

    pub const fn receiver_index(&self) -> u32 {
        self.receiver_index
    }
}

pub struct WgHandshakeInitiator {
    sender_index: u32,
    ephemeral: X25519Keypair,
    static_kp: X25519Keypair,
    psk: [u8; 32],
    chaining_key: [u8; 32],
    hash: [u8; 32],
    reserved: [u8; 3],
    obfs: Option<AmneziaWgObfuscator>,
}

impl std::fmt::Debug for WgHandshakeInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgHandshakeInitiator")
            .field("sender_index", &self.sender_index)
            .finish_non_exhaustive()
    }
}

impl WgHandshakeInitiator {
    pub fn initiate(peer: &WireGuardPeerConfig, sender_index: u32) -> Result<(Self, [u8; 148])> {
        let static_kp = X25519Keypair::from_secret_bytes(*peer.private_key.as_bytes());
        let ephemeral = X25519Keypair::generate();
        let psk = peer
            .preshared_key
            .as_ref()
            .map_or([0_u8; 32], |k| *k.as_bytes());

        let ck0 = blake2s_256(WG_CONSTRUCTION);
        let mut h = wg_hash2(&ck0, WG_IDENTIFIER);
        h = wg_hash2(&h, &peer.peer_public_key);

        let e_pub = *ephemeral.public_bytes();
        let ck1 = wg_kdf1(&ck0, &e_pub);
        h = wg_hash2(&h, &e_pub);

        let es = ephemeral.diffie_hellman(&peer.peer_public_key);
        let (ck2, k1) = wg_kdf2(&ck1, es.as_bytes());
        let enc_static = wg_aead_encrypt(&k1, 0, static_kp.public_bytes(), &h)?;
        h = wg_hash2(&h, &enc_static);

        let ss = static_kp.diffie_hellman(&peer.peer_public_key);
        let (ck3, k2) = wg_kdf2(&ck2, ss.as_bytes());
        let ts = tai64n_now();
        let enc_ts = wg_aead_encrypt(&k2, 0, &ts, &h)?;
        h = wg_hash2(&h, &enc_ts);

        let mut msg = [0_u8; 148];
        msg[0..4].copy_from_slice(&WG_TYPE_HANDSHAKE_INIT.to_le_bytes());
        msg[4..8].copy_from_slice(&sender_index.to_le_bytes());
        msg[8..40].copy_from_slice(&e_pub);
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);
        let mac1 = wg_mac1(&peer.peer_public_key, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);

        let obfs = match peer.amnezia {
            Some(awg) => Some(AmneziaWgObfuscator::new(awg)?),
            None => None,
        };

        Ok((
            Self {
                sender_index,
                ephemeral,
                static_kp,
                psk,
                chaining_key: ck3,
                hash: h,
                reserved: peer.reserved,
                obfs,
            },
            msg,
        ))
    }

    pub fn consume_response(&self, resp: &[u8]) -> Result<WgTransportSession> {
        if resp.len() < 92 {
            return Err(ZurvanError::Protocol(
                "truncated WireGuard handshake response".into(),
            ));
        }
        let msg_type = u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]);
        if msg_type != WG_TYPE_HANDSHAKE_RESP {
            return Err(ZurvanError::Protocol(format!(
                "expected WireGuard handshake response (2), got {msg_type}"
            )));
        }
        let responder_idx = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
        let recv_idx = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if recv_idx != self.sender_index {
            return Err(ZurvanError::Protocol(
                "WireGuard handshake response receiver index mismatch".into(),
            ));
        }
        let mut resp_e = [0_u8; 32];
        resp_e.copy_from_slice(&resp[12..44]);
        let enc_empty = &resp[44..60];

        let mut ck = wg_kdf1(&self.chaining_key, &resp_e);
        let mut h = wg_hash2(&self.hash, &resp_e);

        let ee = self.ephemeral.diffie_hellman(&resp_e);
        ck = wg_kdf1(&ck, ee.as_bytes());
        let se = self.static_kp.diffie_hellman(&resp_e);
        ck = wg_kdf1(&ck, se.as_bytes());

        let (ck_final, tau, k) = wg_kdf3(&ck, &self.psk);
        h = wg_hash2(&h, &tau);
        let _ = wg_aead_decrypt(&k, 0, enc_empty, &h)?;

        let expected_mac1 = wg_mac1(self.static_kp.public_bytes(), &resp[..60]);
        if !constant_time_eq(&resp[60..76], &expected_mac1) {
            return Err(ZurvanError::Protocol(
                "WireGuard handshake response mac1 mismatch".into(),
            ));
        }

        let (send_key, recv_key) = wg_kdf2(&ck_final, &[]);
        Ok(WgTransportSession {
            send_key: SecretKey::new(send_key),
            recv_key: SecretKey::new(recv_key),
            sender_index: self.sender_index,
            receiver_index: responder_idx,
            tx_counter: AtomicU64::new(0),
            replay_window: std::sync::Mutex::new(WgReplayWindow::new()),
            reserved: self.reserved,
            obfs: self.obfs,
        })
    }
}

pub struct WgHandshakeResponder {
    static_kp: X25519Keypair,
    psk: [u8; 32],
    reserved: [u8; 3],
    obfs: Option<AmneziaWgObfuscator>,
    last_timestamps: std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 12]>>,
}

impl std::fmt::Debug for WgHandshakeResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgHandshakeResponder")
            .finish_non_exhaustive()
    }
}

impl WgHandshakeResponder {
    pub fn new(
        private_key: [u8; 32],
        psk: Option<[u8; 32]>,
        reserved: [u8; 3],
        amnezia: Option<AmneziaWgConfig>,
    ) -> Result<Self> {
        let obfs = match amnezia {
            Some(awg) => Some(AmneziaWgObfuscator::new(awg)?),
            None => None,
        };
        Ok(Self {
            static_kp: X25519Keypair::from_secret_bytes(private_key),
            psk: psk.unwrap_or([0_u8; 32]),
            reserved,
            obfs,
            last_timestamps: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub fn handle_initiation(
        &self,
        init: &[u8],
        responder_index: u32,
    ) -> Result<([u8; 92], WgTransportSession)> {
        let (resp, sess, _peer_pub) =
            self.handle_initiation_with_peer(init, responder_index, None)?;
        Ok((resp, sess))
    }

    pub fn handle_initiation_with_peer(
        &self,
        init: &[u8],
        responder_index: u32,
        allowed_peers: Option<&[[u8; 32]]>,
    ) -> Result<([u8; 92], WgTransportSession, [u8; 32])> {
        if init.len() < 148 {
            return Err(ZurvanError::Protocol(
                "truncated WireGuard handshake initiation".into(),
            ));
        }
        let msg_type = u32::from_le_bytes([init[0], init[1], init[2], init[3]]);
        if msg_type != WG_TYPE_HANDSHAKE_INIT {
            return Err(ZurvanError::Protocol(format!(
                "expected WireGuard handshake initiation (1), got {msg_type}"
            )));
        }
        let expected_mac1 = wg_mac1(self.static_kp.public_bytes(), &init[..116]);
        if !constant_time_eq(&init[116..132], &expected_mac1) {
            return Err(ZurvanError::Protocol(
                "WireGuard handshake initiation mac1 mismatch".into(),
            ));
        }
        let initiator_idx = u32::from_le_bytes([init[4], init[5], init[6], init[7]]);
        let mut init_e = [0_u8; 32];
        init_e.copy_from_slice(&init[8..40]);
        let enc_static = &init[40..88];
        let enc_ts = &init[88..116];

        let ck0 = blake2s_256(WG_CONSTRUCTION);
        let mut h = wg_hash2(&ck0, WG_IDENTIFIER);
        h = wg_hash2(&h, self.static_kp.public_bytes());

        let ck1 = wg_kdf1(&ck0, &init_e);
        h = wg_hash2(&h, &init_e);

        let es = self.static_kp.diffie_hellman(&init_e);
        let (ck2, k1) = wg_kdf2(&ck1, es.as_bytes());
        let init_static_vec = wg_aead_decrypt(&k1, 0, enc_static, &h)?;
        let init_static: [u8; 32] = init_static_vec
            .try_into()
            .map_err(|_| ZurvanError::Protocol("invalid WireGuard initiator static key".into()))?;
        if let Some(allowlist) = allowed_peers
            && !allowlist.is_empty()
            && !allowlist.iter().any(|k| constant_time_eq(k, &init_static))
        {
            return Err(ZurvanError::Protocol(
                "WireGuard initiator public key not in allowlist".into(),
            ));
        }
        h = wg_hash2(&h, enc_static);

        let ss = self.static_kp.diffie_hellman(&init_static);
        let (ck3, k2) = wg_kdf2(&ck2, ss.as_bytes());
        let ts_vec = wg_aead_decrypt(&k2, 0, enc_ts, &h)?;
        let ts: [u8; 12] = ts_vec
            .try_into()
            .map_err(|_| ZurvanError::Protocol("invalid WireGuard TAI64N timestamp".into()))?;
        if let Ok(mut guard) = self.last_timestamps.lock() {
            if let Some(prev) = guard.get(&init_static)
                && ts <= *prev
            {
                return Err(ZurvanError::Protocol(
                    "WireGuard handshake initiation timestamp replay detected".into(),
                ));
            }
            if guard.len() >= 4096 {
                guard.clear();
            }
            guard.insert(init_static, ts);
        }
        h = wg_hash2(&h, enc_ts);

        let resp_ephemeral = X25519Keypair::generate();
        let resp_e_pub = *resp_ephemeral.public_bytes();
        let mut ck = wg_kdf1(&ck3, &resp_e_pub);
        h = wg_hash2(&h, &resp_e_pub);

        let ee = resp_ephemeral.diffie_hellman(&init_e);
        ck = wg_kdf1(&ck, ee.as_bytes());
        let se = resp_ephemeral.diffie_hellman(&init_static);
        ck = wg_kdf1(&ck, se.as_bytes());

        let (ck_final, tau, k) = wg_kdf3(&ck, &self.psk);
        h = wg_hash2(&h, &tau);
        let enc_empty = wg_aead_encrypt(&k, 0, &[], &h)?;

        let mut resp = [0_u8; 92];
        resp[0..4].copy_from_slice(&WG_TYPE_HANDSHAKE_RESP.to_le_bytes());
        resp[4..8].copy_from_slice(&responder_index.to_le_bytes());
        resp[8..12].copy_from_slice(&initiator_idx.to_le_bytes());
        resp[12..44].copy_from_slice(&resp_e_pub);
        resp[44..60].copy_from_slice(&enc_empty);
        let mac1 = wg_mac1(&init_static, &resp[..60]);
        resp[60..76].copy_from_slice(&mac1);

        let (recv_key, send_key) = wg_kdf2(&ck_final, &[]);
        Ok((
            resp,
            WgTransportSession {
                send_key: SecretKey::new(send_key),
                recv_key: SecretKey::new(recv_key),
                sender_index: responder_index,
                receiver_index: initiator_idx,
                tx_counter: AtomicU64::new(0),
                replay_window: std::sync::Mutex::new(WgReplayWindow::new()),
                reserved: self.reserved,
                obfs: self.obfs,
            },
            init_static,
        ))
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum = sum.wrapping_add(u32::from(word));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + usize::from(udp_len)) as u16;
    let mut pkt = vec![0_u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn parse_ipv4_udp_packet(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]));
    if udp_len < 8 || ihl + udp_len > pkt.len() {
        return None;
    }
    Some((
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        &pkt[ihl + 8..ihl + udp_len],
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let is_syn = (flags & 0x02) != 0 && payload.is_empty();
    let tcp_hdr_len = if is_syn { 24 } else { 20 };
    let tcp_len = tcp_hdr_len + payload.len();
    let total_len = (20 + tcp_len) as u16;
    let mut pkt = vec![0_u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = if is_syn { 0x60 } else { 0x50 };
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&65535_u16.to_be_bytes());
    if is_syn {
        pkt[40..44].copy_from_slice(&[2, 4, 0x04, 0xb0]);
    } else {
        pkt[40..].copy_from_slice(payload);
    }
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let tcp_csum = ipv4_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, Copy)]
struct ParsedTcpSegment<'a> {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

#[inline]
const fn wg_seq_lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() < 0
}

#[inline]
const fn wg_seq_le(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() <= 0
}

fn parse_ipv4_tcp_packet(pkt: &[u8]) -> Option<ParsedTcpSegment<'_>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len > pkt.len() {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || ihl + 20 > total_len {
        return None;
    }
    let tcp = &pkt[ihl..total_len];
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < 20 || data_off > tcp.len() {
        return None;
    }
    Some(ParsedTcpSegment {
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        payload: &tcp[data_off..],
    })
}

pub fn build_ipv4_udp_packet_pub(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_ipv4_udp_packet(src_ip, src_port, dst_ip, dst_port, payload)
}

pub fn parse_ipv4_udp_packet_pub(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
    parse_ipv4_udp_packet(pkt)
}

fn ipv6_transport_checksum(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_hdr]);
    pseudo.extend_from_slice(segment);
    ipv4_checksum(&pseudo)
}

pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0_u8; 40 + usize::from(udp_len)];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let csum = ipv6_transport_checksum(src_ip, dst_ip, 17, &pkt[40..]);
    pkt[46..48].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn parse_ipv6_udp_packet(pkt: &[u8]) -> Option<(Ipv6Addr, u16, Ipv6Addr, u16, &[u8])> {
    if pkt.len() < 48 || (pkt[0] >> 4) != 6 || pkt[6] != 17 {
        return None;
    }
    let mut s = [0_u8; 16];
    let mut d = [0_u8; 16];
    s.copy_from_slice(&pkt[8..24]);
    d.copy_from_slice(&pkt[24..40]);
    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
    let udp_len = usize::from(u16::from_be_bytes([pkt[44], pkt[45]]));
    if udp_len < 8 || 40 + udp_len > pkt.len() {
        return None;
    }
    Some((
        Ipv6Addr::from(s),
        src_port,
        Ipv6Addr::from(d),
        dst_port,
        &pkt[48..40 + udp_len],
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn build_ipv6_tcp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let is_syn = (flags & 0x02) != 0 && payload.is_empty();
    let tcp_hdr_len = if is_syn { 24 } else { 20 };
    let tcp_len = (tcp_hdr_len + payload.len()) as u16;
    let mut pkt = vec![0_u8; 40 + usize::from(tcp_len)];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&tcp_len.to_be_bytes());
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..48].copy_from_slice(&seq.to_be_bytes());
    pkt[48..52].copy_from_slice(&ack.to_be_bytes());
    pkt[52] = if is_syn { 0x60 } else { 0x50 };
    pkt[53] = flags;
    pkt[54..56].copy_from_slice(&65535_u16.to_be_bytes());
    if is_syn {
        pkt[60..64].copy_from_slice(&[2, 4, 0x04, 0xb0]);
    } else {
        pkt[60..].copy_from_slice(payload);
    }
    let csum = ipv6_transport_checksum(src_ip, dst_ip, 6, &pkt[40..]);
    pkt[56..58].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn parse_ipv6_tcp_packet(pkt: &[u8]) -> Option<ParsedTcpSegment<'_>> {
    if pkt.len() < 60 || (pkt[0] >> 4) != 6 || pkt[6] != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if 40 + payload_len > pkt.len() || payload_len < 20 {
        return None;
    }
    let tcp = &pkt[40..40 + payload_len];
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < 20 || data_off > tcp.len() {
        return None;
    }
    Some(ParsedTcpSegment {
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        payload: &tcp[data_off..],
    })
}

#[derive(Debug, Clone)]
pub struct WireGuardOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub peer: WireGuardPeerConfig,
    pub local_addresses: Vec<String>,
    pub connect_timeout: Duration,
}

pub trait WgPacketTransport: Send + Sync + std::fmt::Debug {
    fn send_packet<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<()>>;
    fn recv_packet(&self) -> BoxFuture<'_, Result<Vec<u8>>>;
}

#[derive(Debug)]
struct UdpWgTransport {
    socket: Arc<UdpSocket>,
    endpoint: SocketAddr,
}

impl WgPacketTransport for UdpWgTransport {
    fn send_packet<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.socket
                .send_to(data, self.endpoint)
                .await
                .map(|_| ())
                .map_err(ZurvanError::Io)
        })
    }

    fn recv_packet(&self) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut buf = [0_u8; 4096];
            let n = self.socket.recv(&mut buf).await.map_err(ZurvanError::Io)?;
            Ok(buf[..n].to_vec())
        })
    }
}

#[derive(Debug)]
struct ActiveWgTunnel {
    transport: Arc<dyn WgPacketTransport>,
    session: Arc<WgTransportSession>,
    local_ipv4: Ipv4Addr,
    local_ipv6: Ipv6Addr,
    tcp_demux: Arc<dashmap::DashMap<u16, tokio::sync::mpsc::Sender<Vec<u8>>>>,
    udp_demux: Arc<dashmap::DashMap<u16, tokio::sync::mpsc::Sender<Vec<u8>>>>,
    demux_task: tokio::task::JoinHandle<()>,
    keepalive_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ActiveWgTunnel {
    fn drop(&mut self) {
        self.demux_task.abort();
        if let Some(ka) = &self.keepalive_task {
            ka.abort();
        }
    }
}

#[derive(Debug)]
pub struct WgUdpPacketConn {
    tunnel: Arc<ActiveWgTunnel>,
    src_port: u16,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl Drop for WgUdpPacketConn {
    fn drop(&mut self) {
        self.tunnel.udp_demux.remove(&self.src_port);
    }
}

impl PacketConn for WgUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            loop {
                let Some(plain) = rx.recv().await else {
                    return Err(ZurvanError::Closed("WireGuard UDP demux closed"));
                };
                if let Some((src_ip, src_port, _dst_ip, dst_port, payload)) =
                    parse_ipv4_udp_packet(&plain)
                    && dst_port == self.src_port
                {
                    let take = payload.len().min(buf.len());
                    buf[..take].copy_from_slice(&payload[..take]);
                    return Ok((take, Address::from_ip(IpAddr::V4(src_ip), src_port)));
                }
                if let Some((src_ip, src_port, _dst_ip, dst_port, payload)) =
                    parse_ipv6_udp_packet(&plain)
                    && dst_port == self.src_port
                {
                    let take = payload.len().min(buf.len());
                    buf[..take].copy_from_slice(&payload[..take]);
                    return Ok((take, Address::from_ip(IpAddr::V6(src_ip), src_port)));
                }
            }
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let dst_ip = match &target.host {
                Host::Ip(ip) => *ip,
                Host::Domain(d) => {
                    let addrs =
                        zurvan_net::resolve_host_cached(d, target.port, Duration::from_secs(5))
                            .await?;
                    addrs[0].ip()
                }
            };
            let ip_pkt = match dst_ip {
                IpAddr::V4(v4) => build_ipv4_udp_packet(
                    self.tunnel.local_ipv4,
                    self.src_port,
                    v4,
                    target.port,
                    buf,
                ),
                IpAddr::V6(v6) => build_ipv6_udp_packet(
                    self.tunnel.local_ipv6,
                    self.src_port,
                    v6,
                    target.port,
                    buf,
                ),
            };
            let wire = self.tunnel.session.encrypt_transport_packet(&ip_pkt)?;
            self.tunnel.transport.send_packet(&wire).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(
            IpAddr::V4(self.tunnel.local_ipv4),
            self.src_port,
        ))
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct WgTcpStream {
    inner: tokio::io::DuplexStream,
    _task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for WgTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgTcpStream").finish_non_exhaustive()
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for WgTcpStream {}

#[derive(Debug)]
pub struct WireGuardOutbound {
    config: WireGuardOutboundConfig,
    obfs: Option<AmneziaWgObfuscator>,
    custom_transport: Option<Arc<dyn WgPacketTransport>>,
    tunnel: tokio::sync::Mutex<Option<Arc<ActiveWgTunnel>>>,
    next_sender_index: AtomicU32,
    next_ephemeral_port: AtomicU16,
}

impl WireGuardOutbound {
    pub fn new(config: WireGuardOutboundConfig) -> Result<Self> {
        let obfs = match config.peer.amnezia {
            Some(awg) => Some(AmneziaWgObfuscator::new(awg)?),
            None => None,
        };
        Ok(Self {
            config,
            obfs,
            custom_transport: None,
            tunnel: tokio::sync::Mutex::new(None),
            next_sender_index: AtomicU32::new(1),
            next_ephemeral_port: AtomicU16::new(40000),
        })
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn WgPacketTransport>) -> Self {
        self.custom_transport = Some(transport);
        self
    }

    pub fn endpoint(&self) -> (&str, u16) {
        (&self.config.server, self.config.server_port)
    }

    fn local_ipv4(&self) -> Ipv4Addr {
        for addr in &self.config.local_addresses {
            let ip_part = addr.split('/').next().unwrap_or(addr);
            if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                return v4;
            }
        }
        Ipv4Addr::new(10, 0, 0, 2)
    }

    fn local_ipv6(&self) -> Ipv6Addr {
        for addr in &self.config.local_addresses {
            let ip_part = addr.split('/').next().unwrap_or(addr);
            if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
                return v6;
            }
        }
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)
    }

    pub async fn send_handshake_init(
        &self,
        socket: &UdpSocket,
        endpoint: SocketAddr,
    ) -> Result<WgHandshakeInitiator> {
        if let Some(obfs) = &self.obfs {
            for junk in obfs.generate_junk_packets() {
                let _ = socket.send_to(&junk, endpoint).await;
            }
        }
        let sender_idx = self.next_sender_index.fetch_add(1, Ordering::Relaxed);
        let (initiator, mut init_msg) =
            WgHandshakeInitiator::initiate(&self.config.peer, sender_idx)?;
        let wire = if let Some(obfs) = &self.obfs {
            obfs.obfuscate_outbound(&init_msg)?
        } else {
            apply_warp_reserved(&mut init_msg, self.config.peer.reserved);
            init_msg.to_vec()
        };
        socket
            .send_to(&wire, endpoint)
            .await
            .map_err(ZurvanError::Io)?;
        Ok(initiator)
    }

    async fn send_handshake_init_on(
        &self,
        transport: &dyn WgPacketTransport,
    ) -> Result<WgHandshakeInitiator> {
        if let Some(obfs) = &self.obfs {
            for junk in obfs.generate_junk_packets() {
                let _ = transport.send_packet(&junk).await;
            }
        }
        let sender_idx = self.next_sender_index.fetch_add(1, Ordering::Relaxed);
        let (initiator, mut init_msg) =
            WgHandshakeInitiator::initiate(&self.config.peer, sender_idx)?;
        let wire = if let Some(obfs) = &self.obfs {
            obfs.obfuscate_outbound(&init_msg)?
        } else {
            apply_warp_reserved(&mut init_msg, self.config.peer.reserved);
            init_msg.to_vec()
        };
        transport.send_packet(&wire).await?;
        Ok(initiator)
    }

    pub async fn ensure_handshake(&self) -> Result<()> {
        let _ = self.get_or_connect_tunnel().await?;
        Ok(())
    }

    async fn get_or_connect_tunnel(&self) -> Result<Arc<ActiveWgTunnel>> {
        let mut guard = self.tunnel.lock().await;
        if let Some(ref active) = *guard {
            if !active.demux_task.is_finished() {
                return Ok(Arc::clone(active));
            }
            *guard = None;
        }

        let transport: Arc<dyn WgPacketTransport> = if let Some(custom) = &self.custom_transport {
            Arc::clone(custom)
        } else {
            let addrs = zurvan_net::resolve_host_cached(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let endpoint = addrs[0];
            let bind_addr: SocketAddr = if endpoint.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let udp = Arc::new(
                zurvan_net::UdpSocketFactory::new(zurvan_net::UdpSocketOptions::default())
                    .bind_tokio(bind_addr)?,
            );
            Arc::new(UdpWgTransport {
                socket: udp,
                endpoint,
            })
        };
        let initiator = self.send_handshake_init_on(transport.as_ref()).await?;

        let resp_raw = tokio::time::timeout(self.config.connect_timeout, transport.recv_packet())
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "wireguard_handshake",
                duration: self.config.connect_timeout,
            })??;
        let resp_standard = if let Some(obfs) = &self.obfs {
            obfs.deobfuscate_inbound(&resp_raw).ok_or_else(|| {
                ZurvanError::Protocol("AmneziaWG handshake response deobfuscation failed".into())
            })?
        } else {
            let mut v = resp_raw;
            strip_warp_reserved(&mut v);
            v
        };
        let session = Arc::new(initiator.consume_response(&resp_standard)?);
        let tcp_demux: Arc<dashmap::DashMap<u16, tokio::sync::mpsc::Sender<Vec<u8>>>> =
            Arc::new(dashmap::DashMap::new());
        let udp_demux: Arc<dashmap::DashMap<u16, tokio::sync::mpsc::Sender<Vec<u8>>>> =
            Arc::new(dashmap::DashMap::new());
        let rx_transport = Arc::clone(&transport);
        let rx_sess = Arc::clone(&session);
        let rx_tcp = Arc::clone(&tcp_demux);
        let rx_udp = Arc::clone(&udp_demux);
        let demux_task = tokio::spawn(async move {
            while let Ok(raw) = rx_transport.recv_packet().await {
                let Ok(plain) = rx_sess.decrypt_transport_packet(&raw) else {
                    continue;
                };
                if let Some(seg) =
                    parse_ipv4_tcp_packet(&plain).or_else(|| parse_ipv6_tcp_packet(&plain))
                {
                    if let Some(tx) = rx_tcp.get(&seg.dst_port) {
                        let _ = tx.try_send(plain);
                    }
                } else if let Some((_, _, _, dst_port, _)) = parse_ipv4_udp_packet(&plain) {
                    if let Some(tx) = rx_udp.get(&dst_port) {
                        let _ = tx.try_send(plain);
                    }
                } else if let Some((_, _, _, dst_port, _)) = parse_ipv6_udp_packet(&plain)
                    && let Some(tx) = rx_udp.get(&dst_port)
                {
                    let _ = tx.try_send(plain);
                }
            }
        });
        let keepalive_task = if self.config.peer.keepalive_secs > 0 {
            let ka_transport = Arc::clone(&transport);
            let ka_sess = Arc::clone(&session);
            let ka_secs = u64::from(self.config.peer.keepalive_secs);
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(ka_secs));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if let Ok(wire) = ka_sess.encrypt_transport_packet(&[])
                        && ka_transport.send_packet(&wire).await.is_err()
                    {
                        break;
                    }
                }
            }))
        } else {
            None
        };
        let active = Arc::new(ActiveWgTunnel {
            transport,
            session,
            local_ipv4: self.local_ipv4(),
            local_ipv6: self.local_ipv6(),
            tcp_demux,
            udp_demux,
            demux_task,
            keepalive_task,
        });
        *guard = Some(Arc::clone(&active));
        drop(guard);
        Ok(active)
    }
}

impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    #[allow(clippy::too_many_lines)]
    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

            let tunnel = self.get_or_connect_tunnel().await?;
            let dst_ip = match &meta.destination.host {
                Host::Ip(ip) => *ip,
                Host::Domain(d) => {
                    let addrs = zurvan_net::resolve_host_cached(
                        d,
                        meta.destination.port,
                        self.config.connect_timeout,
                    )
                    .await?;
                    addrs[0].ip()
                }
            };
            let dst_port = meta.destination.port;
            let src_port = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
            let build_tcp = |seq: u32, ack: u32, flags: u8, payload: &[u8]| match dst_ip {
                IpAddr::V4(v4) => build_ipv4_tcp_packet(
                    tunnel.local_ipv4,
                    src_port,
                    v4,
                    dst_port,
                    seq,
                    ack,
                    flags,
                    payload,
                ),
                IpAddr::V6(v6) => build_ipv6_tcp_packet(
                    tunnel.local_ipv6,
                    src_port,
                    v6,
                    dst_port,
                    seq,
                    ack,
                    flags,
                    payload,
                ),
            };
            let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            tunnel.tcp_demux.insert(src_port, pkt_tx);

            let mut seq: u32 = 1;
            let syn = build_tcp(seq, 0, 0x02, &[]);
            let syn_wire = tunnel.session.encrypt_transport_packet(&syn)?;
            if let Err(err) = tunnel.transport.send_packet(&syn_wire).await {
                tunnel.tcp_demux.remove(&src_port);
                return Err(err);
            }
            seq = seq.wrapping_add(1);

            let deadline = tokio::time::Instant::now() + self.config.connect_timeout;
            let mut syn_retry = tokio::time::interval(Duration::from_millis(500));
            syn_retry.tick().await;
            let mut ack: u32 = loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    tunnel.tcp_demux.remove(&src_port);
                    return Err(ZurvanError::Timeout {
                        operation: "wireguard_tcp_synack",
                        duration: self.config.connect_timeout,
                    });
                }
                let plain = tokio::select! {
                    biased;
                    maybe_p = pkt_rx.recv() => if let Some(p) = maybe_p {
                        p
                    } else {
                        tunnel.tcp_demux.remove(&src_port);
                        return Err(ZurvanError::Closed("WireGuard TCP demux closed"));
                    },
                    _ = syn_retry.tick() => {
                        let _ = tunnel.transport.send_packet(&syn_wire).await;
                        continue;
                    }
                    () = tokio::time::sleep(rem) => {
                        tunnel.tcp_demux.remove(&src_port);
                        return Err(ZurvanError::Timeout {
                            operation: "wireguard_tcp_synack",
                            duration: self.config.connect_timeout,
                        });
                    }
                };
                let parsed =
                    parse_ipv4_tcp_packet(&plain).or_else(|| parse_ipv6_tcp_packet(&plain));
                if let Some(seg) = parsed
                    && seg.src_port == dst_port
                    && seg.dst_port == src_port
                    && (seg.flags & 0x12) == 0x12
                {
                    break seg.seq.wrapping_add(1);
                }
            };

            let ack_pkt = build_tcp(seq, ack, 0x10, &[]);
            let ack_wire = tunnel.session.encrypt_transport_packet(&ack_pkt)?;
            if let Err(err) = tunnel.transport.send_packet(&ack_wire).await {
                tunnel.tcp_demux.remove(&src_port);
                return Err(err);
            }

            let (client_io, mut bridge_io) = tokio::io::duplex(256 * 1024);
            let mtu_payload = usize::from(self.config.peer.mtu)
                .saturating_sub(80)
                .clamp(256, 1400);
            let task = tokio::spawn(async move {
                let mut tx_buf = vec![0_u8; mtu_payload];
                let mut ooo: std::collections::BTreeMap<u32, Vec<u8>> =
                    std::collections::BTreeMap::new();
                let mut unacked: std::collections::VecDeque<(u32, Vec<u8>, tokio::time::Instant)> =
                    std::collections::VecDeque::new();
                let mut fin_seq: Option<u32> = None;
                let mut rto_tick = tokio::time::interval(Duration::from_millis(250));
                rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    tokio::select! {
                        _ = rto_tick.tick(), if !unacked.is_empty() => {
                            let now = tokio::time::Instant::now();
                            for (_, wire, sent_at) in &mut unacked {
                                if now.saturating_duration_since(*sent_at) >= Duration::from_millis(250) {
                                    *sent_at = now;
                                    let _ = tunnel.transport.send_packet(wire).await;
                                }
                            }
                        }
                        r = bridge_io.read(&mut tx_buf), if unacked.len() < 128 => {
                            match r {
                                Ok(0) | Err(_) => {
                                    let fin = match dst_ip {
                                        IpAddr::V4(v4) => build_ipv4_tcp_packet(
                                            tunnel.local_ipv4, src_port, v4, dst_port,
                                            seq, ack, 0x11, &[],
                                        ),
                                        IpAddr::V6(v6) => build_ipv6_tcp_packet(
                                            tunnel.local_ipv6, src_port, v6, dst_port,
                                            seq, ack, 0x11, &[],
                                        ),
                                    };
                                    if let Ok(w) = tunnel.session.encrypt_transport_packet(&fin) {
                                        let _ = tunnel.transport.send_packet(&w).await;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    let data_pkt = match dst_ip {
                                        IpAddr::V4(v4) => build_ipv4_tcp_packet(
                                            tunnel.local_ipv4, src_port, v4, dst_port,
                                            seq, ack, 0x18, &tx_buf[..n],
                                        ),
                                        IpAddr::V6(v6) => build_ipv6_tcp_packet(
                                            tunnel.local_ipv6, src_port, v6, dst_port,
                                            seq, ack, 0x18, &tx_buf[..n],
                                        ),
                                    };
                                    seq = seq.wrapping_add(n as u32);
                                    if let Ok(w) = tunnel.session.encrypt_transport_packet(&data_pkt) {
                                        if tunnel.transport.send_packet(&w).await.is_err() {
                                            break;
                                        }
                                        unacked.push_back((seq, w, tokio::time::Instant::now()));
                                    }
                                }
                            }
                        }
                        maybe_plain = pkt_rx.recv() => {
                            let Some(plain) = maybe_plain else { break };
                            let parsed = parse_ipv4_tcp_packet(&plain).or_else(|| parse_ipv6_tcp_packet(&plain));
                            if let Some(seg) = parsed
                                && seg.src_port == dst_port
                                && seg.dst_port == src_port
                            {
                                if (seg.flags & 0x04) != 0 {
                                    break;
                                }
                                if (seg.flags & 0x10) != 0 {
                                    while let Some(front) = unacked.front() {
                                        if wg_seq_le(front.0, seg.ack) {
                                            unacked.pop_front();
                                        } else {
                                            break;
                                        }
                                    }
                                }
                                let mut send_ack = false;
                                if !seg.payload.is_empty() {
                                    send_ack = true;
                                    if seg.seq == ack {
                                        if bridge_io.write_all(seg.payload).await.is_err() {
                                            break;
                                        }
                                        ack = ack.wrapping_add(seg.payload.len() as u32);
                                        let mut ooo_write_err = false;
                                        while let Some(chunk) = ooo.remove(&ack) {
                                            let len = chunk.len() as u32;
                                            if bridge_io.write_all(&chunk).await.is_err() {
                                                ooo_write_err = true;
                                                break;
                                            }
                                            ack = ack.wrapping_add(len);
                                        }
                                        if ooo_write_err {
                                            break;
                                        }
                                    } else if wg_seq_lt(ack, seg.seq) {
                                        let gap = seg.seq.wrapping_sub(ack);
                                        if gap < 256 * 1024 && ooo.len() < 128 {
                                            ooo.entry(seg.seq)
                                                .or_insert_with(|| seg.payload.to_vec());
                                        }
                                    } else {
                                        let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                                        if wg_seq_lt(ack, seg_end) {
                                            let skip = ack.wrapping_sub(seg.seq) as usize;
                                            if skip < seg.payload.len() {
                                                let tail = &seg.payload[skip..];
                                                if bridge_io.write_all(tail).await.is_err() {
                                                    break;
                                                }
                                                ack = ack.wrapping_add(tail.len() as u32);
                                                let mut ooo_write_err = false;
                                                while let Some(chunk) = ooo.remove(&ack) {
                                                    let len = chunk.len() as u32;
                                                    if bridge_io.write_all(&chunk).await.is_err() {
                                                        ooo_write_err = true;
                                                        break;
                                                    }
                                                    ack = ack.wrapping_add(len);
                                                }
                                                if ooo_write_err {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                if (seg.flags & 0x01) != 0 {
                                    fin_seq = Some(seg.seq.wrapping_add(seg.payload.len() as u32));
                                    send_ack = true;
                                }
                                let peer_closed = fin_seq.is_some_and(|fs| fs == ack);
                                if peer_closed {
                                    ack = ack.wrapping_add(1);
                                }
                                if send_ack {
                                    let ack_p = match dst_ip {
                                        IpAddr::V4(v4) => build_ipv4_tcp_packet(
                                            tunnel.local_ipv4, src_port, v4, dst_port,
                                            seq, ack, 0x10, &[],
                                        ),
                                        IpAddr::V6(v6) => build_ipv6_tcp_packet(
                                            tunnel.local_ipv6, src_port, v6, dst_port,
                                            seq, ack, 0x10, &[],
                                        ),
                                    };
                                    if let Ok(w) = tunnel.session.encrypt_transport_packet(&ack_p) {
                                        let _ = tunnel.transport.send_packet(&w).await;
                                    }
                                }
                                if peer_closed {
                                    let _ = bridge_io.shutdown().await;
                                    break;
                                }
                            }
                        }
                    }
                }
                tunnel.tcp_demux.remove(&src_port);
            });

            Ok(Box::new(WgTcpStream {
                inner: client_io,
                _task: task,
            }) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let tunnel = self.get_or_connect_tunnel().await?;
            let src_port = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = tokio::sync::mpsc::channel(128);
            tunnel.udp_demux.insert(src_port, tx);
            Ok(Box::new(WgUdpPacketConn {
                tunnel,
                src_port,
                rx: tokio::sync::Mutex::new(rx),
            }) as BoxedPacketConn)
        })
    }
}
