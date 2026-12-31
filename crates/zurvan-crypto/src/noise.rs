use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, BytesMut};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};
use zurvan_common::{Result, ZurvanError};

use crate::kex::X25519Keypair;

pub const DNSTT_NOISE_PROLOGUE: &[u8] = b"dnstt 2020-04-13";
pub const NOISE_NK_PROTOCOL_NAME: &[u8] = b"Noise_NK_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_IK_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const MAX_NOISE_MESSAGE_LEN: usize = 65535;
pub const MAX_NOISE_PLAINTEXT_LEN: usize = MAX_NOISE_MESSAGE_LEN - 16;

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2s_g(state: &mut [u32; 16], ia: usize, ib: usize, ic: usize, id: usize, mx: u32, my: u32) {
    state[ia] = state[ia].wrapping_add(state[ib]).wrapping_add(mx);
    state[id] = (state[id] ^ state[ia]).rotate_right(16);
    state[ic] = state[ic].wrapping_add(state[id]);
    state[ib] = (state[ib] ^ state[ic]).rotate_right(12);
    state[ia] = state[ia].wrapping_add(state[ib]).wrapping_add(my);
    state[id] = (state[id] ^ state[ia]).rotate_right(8);
    state[ic] = state[ic].wrapping_add(state[id]);
    state[ib] = (state[ib] ^ state[ic]).rotate_right(7);
}

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0_u32; 16];
    for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        m[idx] = u32::from_le_bytes(*chunk);
    }
    let mut v = [0_u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2S_SIGMA {
        blake2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0020;

    let mut offset = 0_usize;
    let mut total = 0_u64;
    if data.is_empty() {
        let block = [0_u8; 64];
        blake2s_compress(&mut h, &block, 0, true);
    } else {
        while data.len() - offset > 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            offset += 64;
            total += 64;
            blake2s_compress(&mut h, &block, total, false);
        }
        let rem = &data[offset..];
        let mut block = [0_u8; 64];
        block[..rem.len()].copy_from_slice(rem);
        total += rem.len() as u64;
        blake2s_compress(&mut h, &block, total, true);
    }

    let mut out = [0_u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner_in = Vec::with_capacity(64 + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let inner = blake2s_256(&inner_in);

    let mut outer_in = [0_u8; 96];
    outer_in[..64].copy_from_slice(&opad);
    outer_in[64..].copy_from_slice(&inner);
    let out = blake2s_256(&outer_in);
    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_in.zeroize();
    outer_in.zeroize();
    out
}

fn hkdf_blake2s_2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut temp_key = hmac_blake2s(chaining_key, ikm);
    let out1 = hmac_blake2s(&temp_key, &[0x01]);
    let mut in2 = [0_u8; 33];
    in2[..32].copy_from_slice(&out1);
    in2[32] = 0x02;
    let out2 = hmac_blake2s(&temp_key, &in2);
    temp_key.zeroize();
    in2.zeroize();
    (out1, out2)
}

fn noise_nonce(n: u64, big_endian: bool) -> Nonce {
    let mut bytes = [0_u8; 12];
    if big_endian {
        bytes[4..12].copy_from_slice(&n.to_be_bytes());
    } else {
        bytes[4..12].copy_from_slice(&n.to_le_bytes());
    }
    *Nonce::from_slice(&bytes)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NoiseCipherState {
    key: [u8; 32],
    has_key: bool,
    nonce: u64,
    big_endian_nonce: bool,
}

impl std::fmt::Debug for NoiseCipherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseCipherState")
            .field("has_key", &self.has_key)
            .field("nonce", &self.nonce)
            .finish_non_exhaustive()
    }
}

impl NoiseCipherState {
    fn empty() -> Self {
        Self {
            key: [0_u8; 32],
            has_key: false,
            nonce: 0,
            big_endian_nonce: false,
        }
    }

    pub const fn set_big_endian_nonce(&mut self, enabled: bool) {
        self.big_endian_nonce = enabled;
    }

    fn initialize_key(&mut self, key: [u8; 32]) {
        self.key = key;
        self.has_key = true;
        self.nonce = 0;
    }

    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if !self.has_key {
            return Ok(plaintext.to_vec());
        }
        if self.nonce == u64::MAX {
            return Err(ZurvanError::Protocol("noise nonce exhausted".into()));
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| ZurvanError::Protocol("noise chacha key init failed".into()))?;
        let nonce = noise_nonce(self.nonce, self.big_endian_nonce);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| ZurvanError::Protocol("noise encrypt failed".into()))?;
        self.nonce += 1;
        Ok(ct)
    }

    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if !self.has_key {
            return Ok(ciphertext.to_vec());
        }
        if self.nonce == u64::MAX {
            return Err(ZurvanError::Protocol("noise nonce exhausted".into()));
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| ZurvanError::Protocol("noise chacha key init failed".into()))?;
        let nonce = noise_nonce(self.nonce, self.big_endian_nonce);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| ZurvanError::Protocol("noise decrypt auth failed".into()))?;
        self.nonce += 1;
        Ok(pt)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    cipher: NoiseCipherState,
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn new(protocol_name: &[u8]) -> Self {
        let h = if protocol_name.len() <= 32 {
            let mut buf = [0_u8; 32];
            buf[..protocol_name.len()].copy_from_slice(protocol_name);
            buf
        } else {
            blake2s_256(protocol_name)
        };
        Self {
            cipher: NoiseCipherState::empty(),
            ck: h,
            h,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = blake2s_256(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = hkdf_blake2s_2(&self.ck, ikm);
        self.ck = ck;
        self.cipher.initialize_key(temp_k);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let ct = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let pt = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self) -> (NoiseCipherState, NoiseCipherState) {
        let (k1, k2) = hkdf_blake2s_2(&self.ck, &[]);
        let mut c1 = NoiseCipherState::empty();
        let mut c2 = NoiseCipherState::empty();
        c1.initialize_key(k1);
        c2.initialize_key(k2);
        (c1, c2)
    }
}

#[derive(Debug)]
pub struct NoiseTransport {
    pub send: NoiseCipherState,
    pub recv: NoiseCipherState,
}

impl NoiseTransport {
    pub const fn set_big_endian_nonce(&mut self, enabled: bool) {
        self.send.set_big_endian_nonce(enabled);
        self.recv.set_big_endian_nonce(enabled);
    }

    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_NOISE_PLAINTEXT_LEN {
            return Err(ZurvanError::Protocol(
                "noise plaintext exceeds 65519 bytes".into(),
            ));
        }
        self.send.encrypt_with_ad(&[], plaintext)
    }

    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 16 || ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(ZurvanError::Protocol(
                "invalid noise ciphertext length".into(),
            ));
        }
        self.recv.decrypt_with_ad(&[], ciphertext)
    }
}

pub struct NoiseNkInitiator {
    symmetric: SymmetricState,
    e: X25519Keypair,
    rs: [u8; 32],
}

impl std::fmt::Debug for NoiseNkInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseNkInitiator").finish()
    }
}

impl NoiseNkInitiator {
    pub fn new(prologue: &[u8], server_static_pub: [u8; 32]) -> Self {
        let mut symmetric = SymmetricState::new(NOISE_NK_PROTOCOL_NAME);
        symmetric.mix_hash(prologue);
        symmetric.mix_hash(&server_static_pub);
        Self {
            symmetric,
            e: X25519Keypair::generate(),
            rs: server_static_pub,
        }
    }

    pub fn write_message_1(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let e_pub = *self.e.public_bytes();
        self.symmetric.mix_hash(&e_pub);
        let es = self
            .e
            .diffie_hellman_checked(&self.rs)
            .ok_or_else(|| ZurvanError::Protocol("noise NK low-order remote static key".into()))?;
        self.symmetric.mix_key(es.as_bytes());
        let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
        let mut msg = Vec::with_capacity(32 + enc_payload.len());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&enc_payload);
        Ok(msg)
    }

    pub fn read_message_2(mut self, message: &[u8]) -> Result<(Vec<u8>, NoiseTransport)> {
        if message.len() < 32 + 16 {
            return Err(ZurvanError::Protocol("noise NK message 2 truncated".into()));
        }
        let mut re = [0_u8; 32];
        re.copy_from_slice(&message[..32]);
        self.symmetric.mix_hash(&re);
        let ee = self
            .e
            .diffie_hellman_checked(&re)
            .ok_or_else(|| ZurvanError::Protocol("noise NK low-order remote ephemeral key".into()))?;
        self.symmetric.mix_key(ee.as_bytes());
        let payload = self.symmetric.decrypt_and_hash(&message[32..])?;
        let (send, recv) = self.symmetric.split();
        Ok((payload, NoiseTransport { send, recv }))
    }
}

pub struct NoiseIkInitiator {
    symmetric: SymmetricState,
    s: X25519Keypair,
    e: X25519Keypair,
    rs: [u8; 32],
}

impl std::fmt::Debug for NoiseIkInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseIkInitiator").finish()
    }
}

impl NoiseIkInitiator {
    pub fn new(prologue: &[u8], client_static: X25519Keypair, server_static_pub: [u8; 32]) -> Self {
        let mut symmetric = SymmetricState::new(NOISE_IK_PROTOCOL_NAME);
        symmetric.mix_hash(prologue);
        symmetric.mix_hash(&server_static_pub);
        Self {
            symmetric,
            s: client_static,
            e: X25519Keypair::generate(),
            rs: server_static_pub,
        }
    }

    pub fn write_message_1(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let e_pub = *self.e.public_bytes();
        self.symmetric.mix_hash(&e_pub);
        let es = self
            .e
            .diffie_hellman_checked(&self.rs)
            .ok_or_else(|| ZurvanError::Protocol("noise IK low-order remote static key".into()))?;
        self.symmetric.mix_key(es.as_bytes());
        let enc_s = self.symmetric.encrypt_and_hash(self.s.public_bytes())?;
        let ss = self
            .s
            .diffie_hellman_checked(&self.rs)
            .ok_or_else(|| ZurvanError::Protocol("noise IK low-order remote static key".into()))?;
        self.symmetric.mix_key(ss.as_bytes());
        let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
        let mut msg = Vec::with_capacity(32 + enc_s.len() + enc_payload.len());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&enc_s);
        msg.extend_from_slice(&enc_payload);
        Ok(msg)
    }

    pub fn read_message_2(mut self, message: &[u8]) -> Result<(Vec<u8>, NoiseTransport)> {
        if message.len() < 32 + 16 {
            return Err(ZurvanError::Protocol("noise IK message 2 truncated".into()));
        }
        let mut re = [0_u8; 32];
        re.copy_from_slice(&message[..32]);
        self.symmetric.mix_hash(&re);
        let ee = self
            .e
            .diffie_hellman_checked(&re)
            .ok_or_else(|| ZurvanError::Protocol("noise IK low-order remote ephemeral key".into()))?;
        self.symmetric.mix_key(ee.as_bytes());
        let se = self
            .s
            .diffie_hellman_checked(&re)
            .ok_or_else(|| ZurvanError::Protocol("noise IK low-order remote ephemeral key".into()))?;
        self.symmetric.mix_key(se.as_bytes());
        let payload = self.symmetric.decrypt_and_hash(&message[32..])?;
        let (send, recv) = self.symmetric.split();
        Ok((payload, NoiseTransport { send, recv }))
    }
}

pub struct NoiseNkResponder {
    symmetric: SymmetricState,
    s: X25519Keypair,
    re: Option<[u8; 32]>,
}

impl std::fmt::Debug for NoiseNkResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseNkResponder").finish()
    }
}

impl NoiseNkResponder {
    pub fn new(prologue: &[u8], server_static: X25519Keypair) -> Self {
        let mut symmetric = SymmetricState::new(NOISE_NK_PROTOCOL_NAME);
        symmetric.mix_hash(prologue);
        symmetric.mix_hash(server_static.public_bytes());
        Self {
            symmetric,
            s: server_static,
            re: None,
        }
    }

    pub fn read_message_1(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        if message.len() < 32 + 16 {
            return Err(ZurvanError::Protocol("noise NK message 1 truncated".into()));
        }
        let mut re = [0_u8; 32];
        re.copy_from_slice(&message[..32]);
        self.symmetric.mix_hash(&re);
        let es = self
            .s
            .diffie_hellman_checked(&re)
            .ok_or_else(|| ZurvanError::Protocol("noise NK low-order remote ephemeral key".into()))?;
        self.symmetric.mix_key(es.as_bytes());
        self.re = Some(re);
        self.symmetric.decrypt_and_hash(&message[32..])
    }

    pub fn write_message_2(mut self, payload: &[u8]) -> Result<(Vec<u8>, NoiseTransport)> {
        let re = self.re.ok_or_else(|| {
            ZurvanError::Protocol("noise NK responder missing remote ephemeral".into())
        })?;
        let e = X25519Keypair::generate();
        let e_pub = *e.public_bytes();
        self.symmetric.mix_hash(&e_pub);
        let ee = e
            .diffie_hellman_checked(&re)
            .ok_or_else(|| ZurvanError::Protocol("noise NK low-order remote ephemeral key".into()))?;
        self.symmetric.mix_key(ee.as_bytes());
        let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
        let mut msg = Vec::with_capacity(32 + enc_payload.len());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&enc_payload);
        let (recv, send) = self.symmetric.split();
        Ok((msg, NoiseTransport { send, recv }))
    }
}

pub fn encode_hex_key(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn decode_hex_key(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(ZurvanError::Other(format!(
            "expected 64-char hex key, got {} chars",
            trimmed.len()
        )));
    }
    let mut out = [0_u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| ZurvanError::Other("invalid hex byte in key".into()))?;
    }
    Ok(out)
}

pub fn generate_noise_keypair() -> (String, String) {
    let kp = X25519Keypair::generate();
    let priv_hex = encode_hex_key(kp.secret_key().as_bytes());
    let pub_hex = encode_hex_key(kp.public_bytes());
    (priv_hex, pub_hex)
}

pub struct NoiseStream<S> {
    inner: S,
    transport: NoiseTransport,
    read_plain: BytesMut,
    read_raw: BytesMut,
    write_raw: BytesMut,
}

impl<S: std::fmt::Debug> std::fmt::Debug for NoiseStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> NoiseStream<S> {
    pub async fn connect_nk(
        mut inner: S,
        prologue: &[u8],
        server_static_pub: [u8; 32],
    ) -> Result<Self> {
        let mut init = NoiseNkInitiator::new(prologue, server_static_pub);
        let msg1 = init.write_message_1(&[])?;
        write_len_prefixed(&mut inner, &msg1).await?;
        let msg2 = read_len_prefixed(&mut inner).await?;
        let (_payload, transport) = init.read_message_2(&msg2)?;
        Ok(Self {
            inner,
            transport,
            read_plain: BytesMut::new(),
            read_raw: BytesMut::new(),
            write_raw: BytesMut::new(),
        })
    }

    pub async fn accept_nk(
        mut inner: S,
        prologue: &[u8],
        server_static: X25519Keypair,
    ) -> Result<Self> {
        let mut resp = NoiseNkResponder::new(prologue, server_static);
        let msg1 = read_len_prefixed(&mut inner).await?;
        let _payload = resp.read_message_1(&msg1)?;
        let (msg2, transport) = resp.write_message_2(&[])?;
        write_len_prefixed(&mut inner, &msg2).await?;
        Ok(Self {
            inner,
            transport,
            read_plain: BytesMut::new(),
            read_raw: BytesMut::new(),
            write_raw: BytesMut::new(),
        })
    }
}

async fn write_len_prefixed<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> Result<()> {
    if data.len() > MAX_NOISE_MESSAGE_LEN {
        return Err(ZurvanError::Protocol("noise frame exceeds u16::MAX".into()));
    }
    let len = (data.len() as u16).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_len_prefixed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut len_buf = [0_u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0_u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let n = this.read_plain.len().min(buf.remaining());
                buf.put_slice(&this.read_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.read_raw.len() >= 2 {
                let frame_len = u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]) as usize;
                if this.read_raw.len() >= 2 + frame_len {
                    let _ = this.read_raw.split_to(2);
                    let ct = this.read_raw.split_to(frame_len);
                    match this.transport.decrypt_frame(&ct) {
                        Ok(pt) => {
                            this.read_plain.extend_from_slice(&pt);
                            continue;
                        }
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    }
                }
            }
            let mut tmp = [0_u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_raw.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_raw) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "noise inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_raw.split_to(n);
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(16 * 1024);
        let ct = match this.transport.encrypt_frame(&buf[..chunk_len]) {
            Ok(ct) => ct,
            Err(e) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    e.to_string(),
                )));
            }
        };
        this.write_raw.put_u16(ct.len() as u16);
        this.write_raw.extend_from_slice(&ct);
        while !this.write_raw.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_raw) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "noise inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_raw.split_to(n);
                }
            }
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_raw.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_raw) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "noise inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_raw.split_to(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static> zurvan_common::ProxyStream
    for NoiseStream<S>
{
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn blake2s_rfc7693_known_answer_vectors() {
        let abc = blake2s_256(b"abc");
        assert_eq!(
            encode_hex_key(&abc),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        let empty = blake2s_256(b"");
        assert_eq!(
            encode_hex_key(&empty),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
    }

    #[test]
    fn noise_nk_handshake_and_transport_roundtrip_and_tamper_rejection() {
        let server_kp = X25519Keypair::generate();
        let server_pub = *server_kp.public_bytes();

        let mut cli = NoiseNkInitiator::new(DNSTT_NOISE_PROLOGUE, server_pub);
        let mut srv = NoiseNkResponder::new(DNSTT_NOISE_PROLOGUE, server_kp);

        let m1 = cli.write_message_1(b"hello-dnstt").unwrap();
        let p1 = srv.read_message_1(&m1).unwrap();
        assert_eq!(p1, b"hello-dnstt");

        let (m2, mut srv_tr) = srv.write_message_2(b"server-ack").unwrap();
        let (p2, mut cli_tr) = cli.read_message_2(&m2).unwrap();
        assert_eq!(p2, b"server-ack");

        let ct = cli_tr.encrypt_frame(b"secret-tunnel-payload").unwrap();
        let mut tampered = ct.clone();
        tampered[0] ^= 0x80;
        assert!(srv_tr.decrypt_frame(&tampered).is_err());

        let pt = srv_tr.decrypt_frame(&ct).unwrap();
        assert_eq!(pt, b"secret-tunnel-payload");
    }

    #[tokio::test]
    async fn noise_stream_bidirectional_roundtrip() {
        let server_kp = X25519Keypair::generate();
        let server_pub = *server_kp.public_bytes();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let mut s = NoiseStream::accept_nk(s_io, DNSTT_NOISE_PROLOGUE, server_kp)
                .await
                .unwrap();
            let mut buf = [0_u8; 18];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"client-over-noise!");
            s.write_all(b"server-over-noise!").await.unwrap();
            s.flush().await.unwrap();
        });

        let mut c = NoiseStream::connect_nk(c_io, DNSTT_NOISE_PROLOGUE, server_pub)
            .await
            .unwrap();
        c.write_all(b"client-over-noise!").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0_u8; 18];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"server-over-noise!");
        srv.await.unwrap();
    }
}
