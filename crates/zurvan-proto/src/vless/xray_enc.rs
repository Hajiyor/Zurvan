use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use bytes::BytesMut;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_crypto::{AeadAlgorithm, AeadCipher, MlKem768Keypair, X25519Keypair};

const MAX_NONCE: [u8; 12] = [0xFF; 12];
const MAX_WRITE_CHUNK: usize = 8192;

#[derive(Debug, Clone)]
pub enum XrayRelayKey {
    X25519([u8; 32]),
    MlKem768(Vec<u8>),
}

#[derive(Debug, Clone)]
struct ZeroRttSession {
    expire: Instant,
    pfs_key: [u8; 64],
    ticket: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct XrayVlessEncConfig {
    pub xor_mode: u8,
    pub allow_0rtt: bool,
    pub keys: Vec<XrayRelayKey>,
    session: Arc<RwLock<Option<ZeroRttSession>>>,
}

impl XrayVlessEncConfig {
    pub fn parse(spec: &str) -> Result<Self> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(ZurvanError::Protocol(format!(
                "unsupported VLESS encryption format: '{spec}'"
            )));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported VLESS encryption appearance: '{other}'"
                )));
            }
        };
        let allow_0rtt = parts[2] == "0rtt";
        let mut keys = Vec::new();
        for &part in &parts[3..] {
            if part.contains('-') && part.chars().all(|c| c.is_ascii_digit() || c == '-') {
                if let Some((min_s, max_s)) = part.split_once('-')
                    && let (Ok(min_v), Ok(max_v)) = (min_s.parse::<u16>(), max_s.parse::<u16>())
                    && min_v <= max_v
                {
                    continue;
                }
                return Err(ZurvanError::Protocol(format!(
                    "invalid VLESS encryption padding range '{part}'"
                )));
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(part)
                .or_else(|_| URL_SAFE.decode(part))
                .or_else(|_| STANDARD.decode(part))
                .map_err(|e| {
                    ZurvanError::Protocol(format!("invalid base64 key in VLESS encryption: {e}"))
                })?;
            match decoded.len() {
                32 => {
                    let mut arr = [0_u8; 32];
                    arr.copy_from_slice(&decoded);
                    keys.push(XrayRelayKey::X25519(arr));
                }
                1184 => keys.push(XrayRelayKey::MlKem768(decoded)),
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unexpected VLESS encryption key length: {other} bytes (expected 32 or 1184)"
                    )));
                }
            }
        }
        if keys.is_empty() {
            return Err(ZurvanError::Protocol(
                "VLESS encryption config contains no server public keys".to_owned(),
            ));
        }
        Ok(Self {
            xor_mode,
            allow_0rtt,
            keys,
            session: Arc::new(RwLock::new(None)),
        })
    }
}

const DEC_SESSION_CACHE_CAP: usize = 4096;

type DecSessionCache = Arc<dashmap::DashMap<[u8; 16], (Instant, [u8; 64])>>;

#[derive(Debug, Clone)]
pub struct XrayVlessDecConfig {
    pub xor_mode: u8,
    pub ttl_secs: u16,
    pub keys: Vec<[u8; 32]>,
    sessions: DecSessionCache,
}

impl XrayVlessDecConfig {
    pub fn parse(spec: &str) -> Result<Self> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(ZurvanError::Protocol(format!(
                "unsupported VLESS decryption format: '{spec}'"
            )));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported VLESS decryption appearance: '{other}'"
                )));
            }
        };
        let ttl_secs = parts[2]
            .trim_end_matches('s')
            .parse::<u16>()
            .unwrap_or(600)
            .max(1);
        let mut keys = Vec::new();
        for &part in &parts[3..] {
            if part.contains('-') && part.chars().all(|c| c.is_ascii_digit() || c == '-') {
                if let Some((min_s, max_s)) = part.split_once('-')
                    && let (Ok(min_v), Ok(max_v)) = (min_s.parse::<u16>(), max_s.parse::<u16>())
                    && min_v <= max_v
                {
                    continue;
                }
                return Err(ZurvanError::Protocol(format!(
                    "invalid VLESS encryption padding range '{part}'"
                )));
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(part)
                .or_else(|_| URL_SAFE.decode(part))
                .or_else(|_| STANDARD.decode(part))
                .map_err(|e| {
                    ZurvanError::Protocol(format!("invalid base64 key in VLESS decryption: {e}"))
                })?;
            if decoded.len() == 32 {
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&decoded);
                keys.push(arr);
            } else {
                return Err(ZurvanError::Protocol(format!(
                    "unexpected VLESS decryption key length: {} bytes (expected 32)",
                    decoded.len()
                )));
            }
        }
        if keys.is_empty() {
            return Err(ZurvanError::Protocol(
                "VLESS decryption config contains no server private keys".to_owned(),
            ));
        }
        Ok(Self {
            xor_mode,
            ttl_secs,
            keys,
            sessions: Arc::new(dashmap::DashMap::new()),
        })
    }
}

struct XrayAead {
    cipher: AeadCipher,
    nonce: [u8; 12],
}

impl std::fmt::Debug for XrayAead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrayAead").finish_non_exhaustive()
    }
}

impl XrayAead {
    fn new(ctx: &[u8], key: &[u8]) -> Result<Self> {
        let derived = blake3_derive_key_raw(ctx, key);
        let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &derived)?;
        Ok(Self {
            cipher,
            nonce: [0_u8; 12],
        })
    }

    fn inc_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let n = self.inc_nonce();
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.cipher.encrypt_in_place(&n, aad, &mut buf)?;
        Ok(buf)
    }

    fn seal_with_nonce(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.cipher.encrypt_in_place(nonce, aad, &mut buf)?;
        Ok(buf)
    }

    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let n = self.inc_nonce();
        let mut buf = ciphertext.to_vec();
        self.cipher.decrypt_in_place(&n, aad, &mut buf)?;
        Ok(buf)
    }

    fn open_with_nonce(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        self.cipher.decrypt_in_place(nonce, aad, &mut buf)?;
        Ok(buf)
    }
}

#[derive(Debug)]
enum ReadPhase {
    ServerRandom {
        buf: [u8; 16],
        pos: usize,
    },
    PeerPadding {
        buf: Vec<u8>,
        pos: usize,
    },
    Header {
        hdr: [u8; 5],
        pos: usize,
    },
    Body {
        hdr: [u8; 5],
        buf: Vec<u8>,
        pos: usize,
    },
}

struct XrayCtr {
    cipher: Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl std::fmt::Debug for XrayCtr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrayCtr").finish_non_exhaustive()
    }
}

impl XrayCtr {
    fn new(key: &[u8], iv: &[u8; 16]) -> Result<Self> {
        let derived = blake3_derive_key_raw(b"VLESS", key);
        let cipher = Aes256::new_from_slice(&derived)
            .map_err(|e| ZurvanError::Protocol(format!("AES-256 CTR init failed: {e}")))?;
        Ok(Self {
            cipher,
            counter: *iv,
            keystream: [0_u8; 16],
            pos: 16,
        })
    }

    fn xor_in_place(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.pos == 16 {
                let mut block = aes::Block::from(self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(block.as_slice());
                self.pos = 0;
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

#[derive(Debug)]
pub struct XrayVlessEncStream<S> {
    inner: S,
    write_aead: XrayAead,
    read_aead: Option<XrayAead>,
    write_hdr_ctr: Option<XrayCtr>,
    read_hdr_ctr: Option<XrayCtr>,
    united_key: Vec<u8>,
    xor_mode: u8,
    session_cache: Option<Arc<RwLock<Option<ZeroRttSession>>>>,
    pre_write: Option<Vec<u8>>,
    read_phase: ReadPhase,
    plain_read_buf: BytesMut,
    wire_write_buf: BytesMut,
    pending_write_plain: usize,
}

impl<S: ProxyStream> XrayVlessEncStream<S> {
    #[allow(clippy::too_many_lines)]
    pub async fn accept(mut stream: S, config: &XrayVlessDecConfig) -> Result<Self> {
        if config.keys.is_empty() {
            return Err(ZurvanError::Protocol(
                "Xray VLESS decryption requires at least one server private key".to_owned(),
            ));
        }

        let mut iv = [0_u8; 16];
        stream.read_exact(&mut iv).await?;

        let mut nfs_key = [0_u8; 32];
        for (idx, priv_bytes) in config.keys.iter().enumerate() {
            let server_kp = X25519Keypair::from_secret_bytes(*priv_bytes);
            let mut hop_bytes = [0_u8; 32];
            stream.read_exact(&mut hop_bytes).await?;
            if config.xor_mode > 0 {
                let mut pub_ctr = XrayCtr::new(server_kp.public_bytes(), &iv)?;
                pub_ctr.xor_in_place(&mut hop_bytes);
            }
            let hop_secret = *server_kp.diffie_hellman(&hop_bytes).as_bytes();
            if idx == 0 {
                nfs_key = hop_secret;
            } else {
                let mut mix = Vec::with_capacity(64);
                mix.extend_from_slice(&nfs_key);
                mix.extend_from_slice(&hop_secret);
                nfs_key = blake3::derive_key("xray-vless-multi-relay", &mix);
            }
        }

        let mut nfs_aead = XrayAead::new(&iv, &nfs_key)?;
        let mut len_ct = [0_u8; 18];
        stream.read_exact(&mut len_ct).await?;
        let len_plain = nfs_aead.open(&len_ct, &[])?;
        if len_plain.len() != 2 {
            return Err(ZurvanError::Protocol(
                "invalid Xray VLESS handshake length field".to_owned(),
            ));
        }
        let body_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));

        if body_len == 32 {
            let mut ticket_ct = [0_u8; 32];
            stream.read_exact(&mut ticket_ct).await?;
            let ticket_plain = nfs_aead.open(&ticket_ct, &[])?;
            if ticket_plain.len() != 16 {
                return Err(ZurvanError::Protocol(
                    "invalid Xray VLESS 0-RTT ticket length".to_owned(),
                ));
            }
            let mut ticket = [0_u8; 16];
            ticket.copy_from_slice(&ticket_plain);
            let pfs_key = config
                .sessions
                .get(&ticket)
                .filter(|entry| Instant::now() < entry.value().0)
                .map(|entry| entry.value().1)
                .ok_or_else(|| {
                    ZurvanError::Protocol("unknown or expired Xray VLESS 0-RTT ticket".to_owned())
                })?;

            let mut united_key = Vec::with_capacity(96);
            united_key.extend_from_slice(&pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let read_aead = XrayAead::new(&ticket_ct, &united_key)?;
            let mut server_random = [0_u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut server_random);
            stream.write_all(&server_random).await?;
            stream.flush().await?;

            let write_aead = XrayAead::new(&server_random, &united_key)?;
            let read_hdr_ctr = if config.xor_mode == 2 {
                Some(XrayCtr::new(&united_key, &iv)?)
            } else {
                None
            };
            let write_hdr_ctr = if config.xor_mode == 2 {
                Some(XrayCtr::new(&united_key, &server_random)?)
            } else {
                None
            };
            return Ok(Self {
                inner: stream,
                write_aead,
                read_aead: Some(read_aead),
                write_hdr_ctr,
                read_hdr_ctr,
                united_key,
                xor_mode: config.xor_mode,
                session_cache: None,
                pre_write: None,
                read_phase: ReadPhase::Header {
                    hdr: [0_u8; 5],
                    pos: 0,
                },
                plain_read_buf: BytesMut::new(),
                wire_write_buf: BytesMut::new(),
                pending_write_plain: 0,
            });
        }

        if body_len != 1184 + 32 + 16 {
            return Err(ZurvanError::Protocol(format!(
                "unexpected Xray VLESS PFS body length: {body_len}"
            )));
        }
        let mut pfs_pub_ct = vec![0_u8; body_len];
        stream.read_exact(&mut pfs_pub_ct).await?;
        let pfs_public_key = nfs_aead.open(&pfs_pub_ct, &[])?;
        if pfs_public_key.len() != 1184 + 32 {
            return Err(ZurvanError::Protocol(
                "unexpected Xray VLESS PFS public key length".to_owned(),
            ));
        }

        let mut pad_len_ct = [0_u8; 18];
        stream.read_exact(&mut pad_len_ct).await?;
        let pad_len_plain = nfs_aead.open(&pad_len_ct, &[])?;
        if pad_len_plain.len() != 2 {
            return Err(ZurvanError::Protocol(
                "invalid Xray VLESS padding length".to_owned(),
            ));
        }
        let pad_body_len = usize::from(u16::from_be_bytes([pad_len_plain[0], pad_len_plain[1]]));
        if !(16..=16_384).contains(&pad_body_len) {
            return Err(ZurvanError::Protocol(
                "Xray VLESS padding length out of bounds".to_owned(),
            ));
        }
        let mut pad_body_ct = vec![0_u8; pad_body_len];
        stream.read_exact(&mut pad_body_ct).await?;
        let _ = nfs_aead.open(&pad_body_ct, &[])?;

        let (mlkem_ct, mlkem_ss) = MlKem768Keypair::encapsulate(&pfs_public_key[..1184])?;
        let srv_x25519_kp = X25519Keypair::generate();
        let mut cli_x25519_pub = [0_u8; 32];
        cli_x25519_pub.copy_from_slice(&pfs_public_key[1184..1216]);
        let x25519_ss = srv_x25519_kp.diffie_hellman(&cli_x25519_pub);

        let mut pfs_resp_plain = Vec::with_capacity(1088 + 32);
        pfs_resp_plain.extend_from_slice(&mlkem_ct);
        pfs_resp_plain.extend_from_slice(srv_x25519_kp.public_bytes());
        let enc_pfs_resp = nfs_aead.seal_with_nonce(&MAX_NONCE, &pfs_resp_plain, &[])?;

        let mut pfs_key = [0_u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_bytes());
        pfs_key[32..64].copy_from_slice(x25519_ss.as_bytes());

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let read_aead = XrayAead::new(&pfs_public_key, &united_key)?;
        let mut write_aead = XrayAead::new(&pfs_resp_plain, &united_key)?;

        let mut ticket = [0_u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut ticket);
        ticket[0..2].copy_from_slice(&config.ttl_secs.to_be_bytes());
        let now = Instant::now();
        if config.sessions.len() >= DEC_SESSION_CACHE_CAP {
            config.sessions.retain(|_, (exp, _)| now < *exp);
            if config.sessions.len() >= DEC_SESSION_CACHE_CAP
                && let Some(first_key) = config.sessions.iter().next().map(|e| *e.key())
            {
                config.sessions.remove(&first_key);
            }
        }
        config.sessions.insert(
            ticket,
            (
                now + Duration::from_secs(u64::from(config.ttl_secs)),
                pfs_key,
            ),
        );
        let enc_ticket = write_aead.seal(&ticket, &[])?;
        let srv_pad_plain = [0_u8; 16];
        let srv_pad_len = (srv_pad_plain.len() + 16) as u16;
        let enc_srv_pad_len = write_aead.seal(&srv_pad_len.to_be_bytes(), &[])?;
        let enc_srv_pad_body = write_aead.seal(&srv_pad_plain, &[])?;

        let mut resp_wire = Vec::with_capacity(
            enc_pfs_resp.len()
                + enc_ticket.len()
                + enc_srv_pad_len.len()
                + enc_srv_pad_body.len(),
        );
        resp_wire.extend_from_slice(&enc_pfs_resp);
        resp_wire.extend_from_slice(&enc_ticket);
        resp_wire.extend_from_slice(&enc_srv_pad_len);
        resp_wire.extend_from_slice(&enc_srv_pad_body);
        stream.write_all(&resp_wire).await?;
        stream.flush().await?;

        let read_hdr_ctr = if config.xor_mode == 2 {
            let mut riv = [0_u8; 16];
            riv.copy_from_slice(&pfs_public_key[..16]);
            Some(XrayCtr::new(&united_key, &riv)?)
        } else {
            None
        };
        let write_hdr_ctr = if config.xor_mode == 2 {
            let mut wiv = [0_u8; 16];
            wiv.copy_from_slice(&pfs_resp_plain[..16]);
            Some(XrayCtr::new(&united_key, &wiv)?)
        } else {
            None
        };

        Ok(Self {
            inner: stream,
            write_aead,
            read_aead: Some(read_aead),
            write_hdr_ctr,
            read_hdr_ctr,
            united_key,
            xor_mode: config.xor_mode,
            session_cache: None,
            pre_write: None,
            read_phase: ReadPhase::Header {
                hdr: [0_u8; 5],
                pos: 0,
            },
            plain_read_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_plain: 0,
        })
    }

    #[allow(clippy::too_many_lines)]
    pub async fn connect(mut stream: S, config: &XrayVlessEncConfig) -> Result<Self> {
        if config.keys.is_empty() {
            return Err(ZurvanError::Protocol(
                "Xray VLESS encryption requires at least one relay key".to_owned(),
            ));
        }

        let mut iv = [0_u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut iv);

        let mut relay_bytes = Vec::new();
        let mut nfs_key = [0_u8; 32];
        for (idx, relay_key) in config.keys.iter().enumerate() {
            let (mut hop_bytes, server_key_bytes, hop_secret): (Vec<u8>, Vec<u8>, [u8; 32]) =
                match relay_key {
                    XrayRelayKey::X25519(server_pub) => {
                        let kp = X25519Keypair::generate();
                        let ss = kp.diffie_hellman(server_pub);
                        (
                            kp.public_bytes().to_vec(),
                            server_pub.to_vec(),
                            *ss.as_bytes(),
                        )
                    }
                    XrayRelayKey::MlKem768(server_ek) => {
                        let (ct, ss) = MlKem768Keypair::encapsulate(server_ek)?;
                        (ct, server_ek.clone(), *ss.as_bytes())
                    }
                };
            if config.xor_mode > 0 {
                let mut pub_ctr = XrayCtr::new(&server_key_bytes, &iv)?;
                pub_ctr.xor_in_place(&mut hop_bytes);
            }
            relay_bytes.extend_from_slice(&hop_bytes);
            if idx == 0 {
                nfs_key = hop_secret;
            } else {
                let mut mix = Vec::with_capacity(64);
                mix.extend_from_slice(&nfs_key);
                mix.extend_from_slice(&hop_secret);
                nfs_key = blake3::derive_key("xray-vless-multi-relay", &mix);
            }
        }

        let mut nfs_aead = XrayAead::new(&iv, &nfs_key)?;

        if config.allow_0rtt
            && let Ok(guard) = config.session.read()
            && let Some(sess) = guard.as_ref()
            && Instant::now() < sess.expire
        {
            let mut united_key = Vec::with_capacity(96);
            united_key.extend_from_slice(&sess.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let len_ct = nfs_aead.seal(&32_u16.to_be_bytes(), &[])?;
            let ticket_ct = nfs_aead.seal(&sess.ticket, &[])?;

            let mut pre_write =
                Vec::with_capacity(iv.len() + relay_bytes.len() + len_ct.len() + ticket_ct.len());
            pre_write.extend_from_slice(&iv);
            pre_write.extend_from_slice(&relay_bytes);
            pre_write.extend_from_slice(&len_ct);
            pre_write.extend_from_slice(&ticket_ct);

            let write_aead = XrayAead::new(&ticket_ct, &united_key)?;
            let write_hdr_ctr = if config.xor_mode == 2 {
                Some(XrayCtr::new(&united_key, &iv)?)
            } else {
                None
            };

            return Ok(Self {
                inner: stream,
                write_aead,
                read_aead: None,
                write_hdr_ctr,
                read_hdr_ctr: None,
                united_key,
                xor_mode: config.xor_mode,
                session_cache: Some(Arc::clone(&config.session)),
                pre_write: Some(pre_write),
                read_phase: ReadPhase::ServerRandom {
                    buf: [0_u8; 16],
                    pos: 0,
                },
                plain_read_buf: BytesMut::new(),
                wire_write_buf: BytesMut::new(),
                pending_write_plain: 0,
            });
        }

        let mlkem_kp = MlKem768Keypair::generate();
        let x25519_kp = X25519Keypair::generate();
        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(&mlkem_kp.encapsulation_key_bytes());
        pfs_public_key.extend_from_slice(x25519_kp.public_bytes());

        let pfs_body_len: u16 = 1184 + 32 + 16;
        let pfs_len_ct = nfs_aead.seal(&pfs_body_len.to_be_bytes(), &[])?;
        let pfs_pub_ct = nfs_aead.seal(&pfs_public_key, &[])?;

        let pad_plain_len: usize = 128;
        let pad_body_len = (pad_plain_len + 16) as u16;
        let mut pad_plain = vec![0_u8; pad_plain_len];
        rand::rngs::OsRng.fill_bytes(&mut pad_plain);
        let pad_len_ct = nfs_aead.seal(&pad_body_len.to_be_bytes(), &[])?;
        let pad_body_ct = nfs_aead.seal(&pad_plain, &[])?;

        let mut client_hello = Vec::with_capacity(
            iv.len()
                + relay_bytes.len()
                + pfs_len_ct.len()
                + pfs_pub_ct.len()
                + pad_len_ct.len()
                + pad_body_ct.len(),
        );
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relay_bytes);
        client_hello.extend_from_slice(&pfs_len_ct);
        client_hello.extend_from_slice(&pfs_pub_ct);
        client_hello.extend_from_slice(&pad_len_ct);
        client_hello.extend_from_slice(&pad_body_ct);

        stream.write_all(&client_hello).await?;
        stream.flush().await?;

        let mut enc_pfs_resp = vec![0_u8; 1088 + 32 + 16];
        stream.read_exact(&mut enc_pfs_resp).await?;
        let pfs_resp = nfs_aead.open_with_nonce(&MAX_NONCE, &enc_pfs_resp, &[])?;
        if pfs_resp.len() != 1088 + 32 {
            return Err(ZurvanError::Protocol(
                "unexpected Xray PFS response length".to_owned(),
            ));
        }

        let mlkem_ss = mlkem_kp.decapsulate(&pfs_resp[..1088])?;
        let mut peer_x25519 = [0_u8; 32];
        peer_x25519.copy_from_slice(&pfs_resp[1088..1120]);
        let x25519_ss = x25519_kp.diffie_hellman(&peer_x25519);

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(mlkem_ss.as_bytes());
        united_key.extend_from_slice(x25519_ss.as_bytes());
        united_key.extend_from_slice(&nfs_key);

        let write_aead = XrayAead::new(&pfs_public_key, &united_key)?;
        let mut read_aead = XrayAead::new(&pfs_resp[..1120], &united_key)?;

        let mut enc_ticket = [0_u8; 32];
        stream.read_exact(&mut enc_ticket).await?;
        let ticket_plain = read_aead.open(&enc_ticket, &[])?;

        if config.allow_0rtt && ticket_plain.len() == 16 {
            let seconds = u16::from_be_bytes([ticket_plain[0], ticket_plain[1]]);
            if seconds > 0 {
                let mut pfs_key = [0_u8; 64];
                pfs_key[..32].copy_from_slice(mlkem_ss.as_bytes());
                pfs_key[32..].copy_from_slice(x25519_ss.as_bytes());
                let mut ticket = [0_u8; 16];
                ticket.copy_from_slice(&ticket_plain);
                if let Ok(mut guard) = config.session.write() {
                    *guard = Some(ZeroRttSession {
                        expire: Instant::now() + Duration::from_secs(u64::from(seconds)),
                        pfs_key,
                        ticket,
                    });
                }
            }
        }

        let mut enc_pad_len = [0_u8; 18];
        stream.read_exact(&mut enc_pad_len).await?;
        let pad_len_plain = read_aead.open(&enc_pad_len, &[])?;
        if pad_len_plain.len() != 2 {
            return Err(ZurvanError::Protocol(
                "invalid Xray peer padding length".to_owned(),
            ));
        }
        let peer_pad_len = usize::from(u16::from_be_bytes([pad_len_plain[0], pad_len_plain[1]]));

        let (write_hdr_ctr, read_hdr_ctr) = if config.xor_mode == 2 {
            let mut ticket_iv = [0_u8; 16];
            if ticket_plain.len() >= 16 {
                ticket_iv.copy_from_slice(&ticket_plain[..16]);
            }
            (
                Some(XrayCtr::new(&united_key, &iv)?),
                Some(XrayCtr::new(&united_key, &ticket_iv)?),
            )
        } else {
            (None, None)
        };

        let read_phase = if peer_pad_len > 0 {
            ReadPhase::PeerPadding {
                buf: vec![0_u8; peer_pad_len],
                pos: 0,
            }
        } else {
            ReadPhase::Header {
                hdr: [0_u8; 5],
                pos: 0,
            }
        };

        Ok(Self {
            inner: stream,
            write_aead,
            read_aead: Some(read_aead),
            write_hdr_ctr,
            read_hdr_ctr,
            united_key,
            xor_mode: config.xor_mode,
            session_cache: None,
            pre_write: None,
            read_phase,
            plain_read_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_plain: 0,
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XrayVlessEncStream<S> {
    #[allow(clippy::too_many_lines)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain_read_buf.is_empty() {
                let take = this.plain_read_buf.len().min(buf.remaining());
                let chunk = this.plain_read_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_phase {
                ReadPhase::ServerRandom { buf: sbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut sbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == 16 {
                                let server_random = *sbuf;
                                let aead = match XrayAead::new(&server_random, &this.united_key) {
                                    Ok(a) => a,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                this.read_aead = Some(aead);
                                if this.xor_mode == 2 {
                                    match XrayCtr::new(&this.united_key, &server_random) {
                                        Ok(c) => this.read_hdr_ctr = Some(c),
                                        Err(e) => {
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                e.to_string(),
                                            )));
                                        }
                                    }
                                }
                                this.read_phase = ReadPhase::Header {
                                    hdr: [0_u8; 5],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                ReadPhase::PeerPadding { buf: pbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut pbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == pbuf.len() {
                                let padding_ct = std::mem::take(pbuf);
                                let Some(read_aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "missing Xray read AEAD",
                                    )));
                                };
                                if let Err(e) = read_aead.open(&padding_ct, &[]) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )));
                                }
                                this.read_phase = ReadPhase::Header {
                                    hdr: [0_u8; 5],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                ReadPhase::Header { hdr, pos } => {
                    let mut tmp = ReadBuf::new(&mut hdr[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == 5 {
                                let mut h = *hdr;
                                if let Some(ctr) = &mut this.read_hdr_ctr {
                                    ctr.xor_in_place(&mut h);
                                }
                                let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
                                if h[0] != 23
                                    || h[1] != 3
                                    || h[2] != 3
                                    || !(17..=16640).contains(&len)
                                {
                                    if let Some(cache) = this.session_cache.take()
                                        && let Ok(mut guard) = cache.write()
                                        && guard.as_ref().is_some_and(|s| {
                                            this.united_key.starts_with(&s.pfs_key)
                                        })
                                    {
                                        *guard = None;
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("invalid Xray VLESS record header: {h:?}"),
                                    )));
                                }
                                this.session_cache = None;
                                this.read_phase = ReadPhase::Body {
                                    hdr: h,
                                    buf: vec![0_u8; len],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                ReadPhase::Body {
                    hdr,
                    buf: body_buf,
                    pos,
                } => {
                    let mut tmp = ReadBuf::new(&mut body_buf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Xray VLESS encrypted record",
                                )));
                            }
                            *pos += n;
                            if *pos == body_buf.len() {
                                let h = *hdr;
                                let body_ct = std::mem::take(body_buf);
                                let Some(read_aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "missing Xray read AEAD",
                                    )));
                                };
                                let plain = match read_aead.open(&body_ct, &h) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                this.plain_read_buf.extend_from_slice(&plain);
                                this.read_phase = ReadPhase::Header {
                                    hdr: [0_u8; 5],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XrayVlessEncStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wire_write_buf.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let chunk_len = buf.len().min(MAX_WRITE_CHUNK);
            let rec_len = (chunk_len + 16) as u16;
            let hdr = [23_u8, 3, 3, (rec_len >> 8) as u8, rec_len as u8];
            let ct = match this.write_aead.seal(&buf[..chunk_len], &hdr) {
                Ok(c) => c,
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            };
            let mut wire_hdr = hdr;
            if let Some(ctr) = &mut this.write_hdr_ctr {
                ctr.xor_in_place(&mut wire_hdr);
            }
            let pre = this.pre_write.take();
            let pre_len = pre.as_ref().map_or(0, Vec::len);
            this.wire_write_buf.reserve(pre_len + 5 + ct.len());
            if let Some(pre_bytes) = pre {
                this.wire_write_buf.extend_from_slice(&pre_bytes);
            }
            this.wire_write_buf.extend_from_slice(&wire_hdr);
            this.wire_write_buf.extend_from_slice(&ct);
            this.pending_write_plain = chunk_len;
        }

        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on XrayVlessEncStream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.wire_write_buf.split_to(n);
                }
            }
        }

        let written = this.pending_write_plain;
        this.pending_write_plain = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(pre_bytes) = this.pre_write.take() {
            let mut combined = BytesMut::with_capacity(pre_bytes.len() + this.wire_write_buf.len());
            combined.extend_from_slice(&pre_bytes);
            combined.extend_from_slice(&this.wire_write_buf);
            this.wire_write_buf = combined;
        }
        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing XrayVlessEncStream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.wire_write_buf.split_to(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for XrayVlessEncStream<S> {}

const B3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_PARENT: u32 = 1 << 2;
const FLAG_ROOT: u32 = 1 << 3;
const FLAG_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const FLAG_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

pub fn blake3_derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    if let Ok(ctx_str) = std::str::from_utf8(context) {
        return zurvan_crypto::blake3_derive_key(ctx_str, key_material);
    }
    let ctx_key_bytes = b3_hash_with_flags(B3_IV, context, FLAG_DERIVE_KEY_CONTEXT);
    let mut ctx_key_words = [0_u32; 8];
    let (chunks, _) = ctx_key_bytes.as_chunks::<4>();
    for (w, &chunk) in ctx_key_words.iter_mut().zip(chunks) {
        *w = u32::from_le_bytes(chunk);
    }
    b3_hash_with_flags(ctx_key_words, key_material, FLAG_DERIVE_KEY_MATERIAL)
}

fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut permuted = [0_u32; 16];
            for i in 0..16 {
                permuted[i] = m[B3_MSG_PERM[i]];
            }
            m = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn b3_first_8(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn b3_words_from_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0_u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0_u32; 16];
    let (chunks, _) = padded.as_chunks::<4>();
    for (w, &c) in words.iter_mut().zip(chunks) {
        *w = u32::from_le_bytes(c);
    }
    words
}

fn b3_chunk_cv(
    key: [u32; 8],
    chunk: &[u8],
    chunk_counter: u64,
    base_flags: u32,
    is_root: bool,
) -> [u32; 8] {
    let mut cv = key;
    if chunk.is_empty() {
        let mut flags = base_flags | FLAG_CHUNK_START | FLAG_CHUNK_END;
        if is_root {
            flags |= FLAG_ROOT;
        }
        return b3_first_8(b3_compress(&cv, &[0_u32; 16], chunk_counter, 0, flags));
    }
    let blocks: Vec<&[u8]> = chunk.chunks(64).collect();
    for (idx, block) in blocks.iter().enumerate() {
        let mut flags = base_flags;
        if idx == 0 {
            flags |= FLAG_CHUNK_START;
        }
        if idx + 1 == blocks.len() {
            flags |= FLAG_CHUNK_END;
            if is_root {
                flags |= FLAG_ROOT;
            }
        }
        let words = b3_words_from_block(block);
        cv = b3_first_8(b3_compress(
            &cv,
            &words,
            chunk_counter,
            block.len() as u32,
            flags,
        ));
    }
    cv
}

fn b3_parent_cv(
    left: [u32; 8],
    right: [u32; 8],
    key: [u32; 8],
    base_flags: u32,
    is_root: bool,
) -> [u32; 8] {
    let mut words = [0_u32; 16];
    words[..8].copy_from_slice(&left);
    words[8..].copy_from_slice(&right);
    let mut flags = base_flags | FLAG_PARENT;
    if is_root {
        flags |= FLAG_ROOT;
    }
    b3_first_8(b3_compress(&key, &words, 0, 64, flags))
}

fn b3_hash_with_flags(key: [u32; 8], input: &[u8], base_flags: u32) -> [u8; 32] {
    let final_cv = if input.len() <= 1024 {
        b3_chunk_cv(key, input, 0, base_flags, true)
    } else {
        let mut cv_stack: Vec<[u32; 8]> = Vec::new();
        let chunks: Vec<&[u8]> = input.chunks(1024).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut new_cv = b3_chunk_cv(key, chunk, idx as u64, base_flags, false);
            let mut total_chunks = (idx + 1) as u64;
            if idx + 1 < chunks.len() {
                while (total_chunks & 1) == 0 {
                    if let Some(left) = cv_stack.pop() {
                        new_cv = b3_parent_cv(left, new_cv, key, base_flags, false);
                    }
                    total_chunks >>= 1;
                }
            }
            cv_stack.push(new_cv);
        }
        while cv_stack.len() > 1 {
            let right = cv_stack.pop().unwrap_or([0; 8]);
            let left = cv_stack.pop().unwrap_or([0; 8]);
            let is_root = cv_stack.is_empty();
            cv_stack.push(b3_parent_cv(left, right, key, base_flags, is_root));
        }
        cv_stack.pop().unwrap_or([0; 8])
    };

    let mut out = [0_u8; 32];
    let (out_chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in out_chunks.iter_mut().zip(final_cv.iter()) {
        *chunk = word.to_le_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_derive_key_raw_matches_official_crate_short_and_multichunk() {
        let short_ctx = "zurvan-test-context";
        let key = b"super-secret-united-key-material-0123456789";
        assert_eq!(
            blake3_derive_key_raw(short_ctx.as_bytes(), key),
            zurvan_crypto::blake3_derive_key(short_ctx, key)
        );

        let long_ctx = "A".repeat(1216);
        assert_eq!(
            blake3_derive_key_raw(long_ctx.as_bytes(), key),
            zurvan_crypto::blake3_derive_key(&long_ctx, key)
        );
    }

    #[test]
    fn parses_real_world_xray_mlkem768x25519plus_string() {
        let spec = "mlkem768x25519plus.native.0rtt.MzHz6zah_WN5IXz6x0TzeurCF9Bw81GLi69h9wzH_DA";
        let cfg = XrayVlessEncConfig::parse(spec).unwrap();
        assert_eq!(cfg.xor_mode, 0);
        assert!(cfg.allow_0rtt);
        assert_eq!(cfg.keys.len(), 1);
    }

    #[tokio::test]
    async fn zero_rtt_session_resumes_immediately_and_exchanges_records() {
        let server_kp = X25519Keypair::generate();
        let pub_b64 = URL_SAFE_NO_PAD.encode(server_kp.public_bytes());
        let cfg = XrayVlessEncConfig::parse(&format!("mlkem768x25519plus.native.0rtt.{pub_b64}"))
            .unwrap();

        let pfs_key = [0x42_u8; 64];
        let mut ticket = [0x11_u8; 16];
        ticket[0..2].copy_from_slice(&600_u16.to_be_bytes());
        *cfg.session.write().unwrap() = Some(ZeroRttSession {
            expire: Instant::now() + Duration::from_secs(600),
            pfs_key,
            ticket,
        });

        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let mut client = XrayVlessEncStream::connect(client_io, &cfg).await.unwrap();
        assert!(client.pre_write.is_some());

        let server_task = tokio::spawn(async move {
            let mut hello = [0_u8; 98];
            server_io.read_exact(&mut hello).await.unwrap();
            let iv = &hello[0..16];
            let mut cli_pub = [0_u8; 32];
            cli_pub.copy_from_slice(&hello[16..48]);
            let nfs_ss = server_kp.diffie_hellman(&cli_pub);
            let mut nfs_aead = XrayAead::new(iv, nfs_ss.as_bytes()).unwrap();
            let len_plain = nfs_aead.open(&hello[48..66], &[]).unwrap();
            assert_eq!(len_plain, 32_u16.to_be_bytes());
            let ticket_plain = nfs_aead.open(&hello[66..98], &[]).unwrap();
            assert_eq!(ticket_plain.as_slice(), &ticket);

            let mut united = Vec::with_capacity(96);
            united.extend_from_slice(&pfs_key);
            united.extend_from_slice(nfs_ss.as_bytes());
            let mut srv_read = XrayAead::new(&hello[66..98], &united).unwrap();

            let mut hdr = [0_u8; 5];
            server_io.read_exact(&mut hdr).await.unwrap();
            let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0_u8; rec_len];
            server_io.read_exact(&mut body).await.unwrap();
            let msg = srv_read.open(&body, &hdr).unwrap();
            assert_eq!(msg, b"hello-0rtt");

            let server_random = [0x99_u8; 16];
            server_io.write_all(&server_random).await.unwrap();
            let mut srv_write = XrayAead::new(&server_random, &united).unwrap();
            let reply = b"pong-0rtt";
            let rlen = (reply.len() + 16) as u16;
            let rhdr = [23_u8, 3, 3, (rlen >> 8) as u8, rlen as u8];
            let rct = srv_write.seal(reply, &rhdr).unwrap();
            server_io.write_all(&rhdr).await.unwrap();
            server_io.write_all(&rct).await.unwrap();
            server_io.flush().await.unwrap();
        });

        client.write_all(b"hello-0rtt").await.unwrap();
        client.flush().await.unwrap();
        assert!(client.pre_write.is_none());

        let mut got = [0_u8; 9];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong-0rtt");
        server_task.await.unwrap();
    }
}
