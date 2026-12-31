use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Address, Host, Result, ZurvanError};
use zurvan_crypto::{AeadAlgorithm, AeadCipher, ReplayFilter, blake3_derive_key, blake3_hash};

const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

pub const SS2022_MAX_TIMESTAMP_DIFF_SECS: u64 = 30;
const TYPE_CLIENT: u8 = 0x00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Cipher {
    pub fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported Shadowsocks 2022 cipher: '{other}'"
            ))),
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub const fn aead(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }
}

pub fn decode_psk(cipher: Ss2022Cipher, b64: &str) -> Result<Vec<u8>> {
    let raw = BASE64
        .decode(b64.trim())
        .map_err(|err| ZurvanError::Protocol(format!("invalid Base64 SS-2022 PSK: {err}")))?;
    if raw.len() != cipher.key_len() {
        return Err(ZurvanError::Protocol(format!(
            "SS-2022 PSK length {} != expected {} for {cipher:?}",
            raw.len(),
            cipher.key_len()
        )));
    }
    Ok(raw)
}

pub fn derive_session_subkey(cipher: Ss2022Cipher, psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let derived = blake3_derive_key(SESSION_SUBKEY_CONTEXT, &km);
    derived[..cipher.key_len()].to_vec()
}

pub fn derive_identity_subkey(cipher: Ss2022Cipher, identity_psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut km = Vec::with_capacity(identity_psk.len() + salt.len());
    km.extend_from_slice(identity_psk);
    km.extend_from_slice(salt);
    let derived = blake3_derive_key(IDENTITY_SUBKEY_CONTEXT, &km);
    derived[..cipher.key_len()].to_vec()
}

#[derive(Debug, Default)]
pub struct Ss2022IdentityTable {
    users: HashMap<[u8; 16], (String, Vec<u8>)>,
}

impl Ss2022IdentityTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, user_psk: Vec<u8>) {
        let hash = user_psk_hash(&user_psk);
        self.users.insert(hash, (name.into(), user_psk));
    }

    pub fn encode_eih(
        cipher: Ss2022Cipher,
        identity_psk: &[u8],
        user_psk: &[u8],
        salt: &[u8],
    ) -> Result<[u8; 16]> {
        let subkey = derive_identity_subkey(cipher, identity_psk, salt);
        let mut block = user_psk_hash(user_psk);
        aes_ecb_encrypt_block(cipher, &subkey, &mut block)?;
        Ok(block)
    }

    pub fn resolve_eih(
        &self,
        cipher: Ss2022Cipher,
        identity_psk: &[u8],
        eih: &[u8; 16],
        salt: &[u8],
    ) -> Result<Option<(&str, &[u8])>> {
        let subkey = derive_identity_subkey(cipher, identity_psk, salt);
        let mut block = *eih;
        aes_ecb_decrypt_block(cipher, &subkey, &mut block)?;
        Ok(self
            .users
            .get(&block)
            .map(|(name, psk)| (name.as_str(), psk.as_slice())))
    }
}

#[derive(Debug)]
pub struct Ss2022Codec {
    cipher: Ss2022Cipher,
    psk: Vec<u8>,
    replay_filter: ReplayFilter,
}

impl Ss2022Codec {
    pub fn new(cipher: Ss2022Cipher, psk: Vec<u8>) -> Result<Self> {
        if psk.len() != cipher.key_len() {
            return Err(ZurvanError::Protocol(format!(
                "invalid SS-2022 PSK length {} (expected {})",
                psk.len(),
                cipher.key_len()
            )));
        }
        Ok(Self {
            cipher,
            psk,
            replay_filter: ReplayFilter::new(Duration::from_secs(120), 65_536),
        })
    }

    pub async fn write_tcp_client_request<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        dest: &Address,
        initial_payload: &[u8],
    ) -> Result<()> {
        let mut salt = vec![0_u8; self.cipher.key_len()];
        rand::thread_rng().fill_bytes(&mut salt);

        let subkey = derive_session_subkey(self.cipher, &self.psk, &salt);
        let aead = AeadCipher::new(self.cipher.aead(), &subkey)?;

        let mut var_hdr = encode_socks_addr(dest)?;
        var_hdr.extend_from_slice(&0_u16.to_be_bytes());
        var_hdr.extend_from_slice(initial_payload);
        let var_len = u16::try_from(var_hdr.len())
            .map_err(|_| ZurvanError::Protocol("SS-2022 variable header too large".to_owned()))?;

        let mut fixed = Vec::with_capacity(11 + 16);
        fixed.push(TYPE_CLIENT);
        fixed.extend_from_slice(&unix_now_secs().to_be_bytes());
        fixed.extend_from_slice(&var_len.to_be_bytes());
        aead.encrypt_in_place(&le_nonce(0), &[], &mut fixed)?;

        aead.encrypt_in_place(&le_nonce(1), &[], &mut var_hdr)?;

        writer.write_all(&salt).await?;
        writer.write_all(&fixed).await?;
        writer.write_all(&var_hdr).await?;
        Ok(())
    }

    pub async fn read_tcp_client_request<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
    ) -> Result<(Address, Vec<u8>)> {
        let mut salt = vec![0_u8; self.cipher.key_len()];
        reader.read_exact(&mut salt).await?;

        let subkey = derive_session_subkey(self.cipher, &self.psk, &salt);
        let aead = AeadCipher::new(self.cipher.aead(), &subkey)?;

        let mut fixed = vec![0_u8; 11 + 16];
        reader.read_exact(&mut fixed).await?;
        aead.decrypt_in_place(&le_nonce(0), &[], &mut fixed)?;
        if fixed[0] != TYPE_CLIENT {
            return Err(ZurvanError::Protocol(
                "invalid SS-2022 TCP header type".to_owned(),
            ));
        }
        let ts = u64::from_be_bytes(
            fixed[1..9]
                .try_into()
                .map_err(|_| ZurvanError::Protocol("invalid timestamp slice".to_owned()))?,
        );
        if unix_now_secs().abs_diff(ts) > SS2022_MAX_TIMESTAMP_DIFF_SECS {
            return Err(ZurvanError::Protocol(
                "SS-2022 TCP timestamp outside +/-30s window".to_owned(),
            ));
        }
        if !self.replay_filter.check_and_insert(&salt) {
            return Err(ZurvanError::Protocol(
                "replayed Shadowsocks 2022 TCP salt rejected".to_owned(),
            ));
        }
        let var_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
        let mut var_hdr = vec![0_u8; var_len + 16];
        reader.read_exact(&mut var_hdr).await?;
        aead.decrypt_in_place(&le_nonce(1), &[], &mut var_hdr)?;

        let (dest, offset) = decode_socks_addr(&var_hdr)?;
        if offset + 2 > var_hdr.len() {
            return Err(ZurvanError::Protocol(
                "truncated SS-2022 padding length".to_owned(),
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([var_hdr[offset], var_hdr[offset + 1]]));
        let payload_start = offset + 2 + pad_len;
        if payload_start > var_hdr.len() {
            return Err(ZurvanError::Protocol(
                "truncated SS-2022 padding".to_owned(),
            ));
        }
        Ok((dest, var_hdr[payload_start..].to_vec()))
    }

    pub fn encode_udp_packet(
        &self,
        session_id: u64,
        packet_id: u64,
        dest: &Address,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let mut header = [0_u8; 16];
        header[0..8].copy_from_slice(&session_id.to_be_bytes());
        header[8..16].copy_from_slice(&packet_id.to_be_bytes());

        let mut nonce = [0_u8; 12];
        nonce.copy_from_slice(&header[4..16]);

        let subkey = derive_session_subkey(self.cipher, &self.psk, &session_id.to_be_bytes());
        let aead = AeadCipher::new(self.cipher.aead(), &subkey)?;

        let mut body = Vec::with_capacity(32 + payload.len());
        body.push(TYPE_CLIENT);
        body.extend_from_slice(&unix_now_secs().to_be_bytes());
        body.extend_from_slice(&0_u16.to_be_bytes());
        body.extend_from_slice(&encode_socks_addr(dest)?);
        body.extend_from_slice(payload);
        aead.encrypt_in_place(&nonce, &[], &mut body)?;

        let mut enc_hdr = header;
        if self.cipher != Ss2022Cipher::ChaCha20Poly1305 {
            aes_ecb_encrypt_block(self.cipher, &self.psk, &mut enc_hdr)?;
        }

        let mut out = Vec::with_capacity(16 + body.len());
        out.extend_from_slice(&enc_hdr);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode_udp_packet(&self, packet: &[u8]) -> Result<(u64, u64, Address, Vec<u8>)> {
        if packet.len() < 16 + 16 + 11 {
            return Err(ZurvanError::Protocol(
                "SS-2022 UDP packet too short".to_owned(),
            ));
        }
        let mut header: [u8; 16] = packet[..16]
            .try_into()
            .map_err(|_| ZurvanError::Protocol("invalid UDP header".to_owned()))?;
        if self.cipher != Ss2022Cipher::ChaCha20Poly1305 {
            aes_ecb_decrypt_block(self.cipher, &self.psk, &mut header)?;
        }

        let session_id = u64::from_be_bytes(
            header[0..8]
                .try_into()
                .map_err(|_| ZurvanError::Protocol("invalid session_id".to_owned()))?,
        );
        let packet_id = u64::from_be_bytes(
            header[8..16]
                .try_into()
                .map_err(|_| ZurvanError::Protocol("invalid packet_id".to_owned()))?,
        );

        let mut nonce = [0_u8; 12];
        nonce.copy_from_slice(&header[4..16]);

        let subkey = derive_session_subkey(self.cipher, &self.psk, &session_id.to_be_bytes());
        let aead = AeadCipher::new(self.cipher.aead(), &subkey)?;

        let mut body = packet[16..].to_vec();
        aead.decrypt_in_place(&nonce, &[], &mut body)?;
        if body.len() < 11 || body[0] != TYPE_CLIENT {
            return Err(ZurvanError::Protocol("invalid SS-2022 UDP body".to_owned()));
        }
        if !self.replay_filter.check_and_insert(&header) {
            return Err(ZurvanError::Protocol(
                "replayed Shadowsocks 2022 UDP packet rejected".to_owned(),
            ));
        }
        let ts = u64::from_be_bytes(
            body[1..9]
                .try_into()
                .map_err(|_| ZurvanError::Protocol("invalid UDP timestamp".to_owned()))?,
        );
        if unix_now_secs().abs_diff(ts) > SS2022_MAX_TIMESTAMP_DIFF_SECS {
            return Err(ZurvanError::Protocol(
                "SS-2022 UDP timestamp outside +/-30s window".to_owned(),
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([body[9], body[10]]));
        let addr_start = 11 + pad_len;
        if addr_start >= body.len() {
            return Err(ZurvanError::Protocol(
                "truncated SS-2022 UDP padding".to_owned(),
            ));
        }
        let (dest, consumed) = decode_socks_addr(&body[addr_start..])?;
        Ok((
            session_id,
            packet_id,
            dest,
            body[addr_start + consumed..].to_vec(),
        ))
    }
}

fn user_psk_hash(user_psk: &[u8]) -> [u8; 16] {
    let digest = blake3_hash(user_psk);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn aes_ecb_encrypt_block(cipher: Ss2022Cipher, key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let c = Aes128::new_from_slice(key)
                .map_err(|_| ZurvanError::Protocol("AES-128 key error".to_owned()))?;
            c.encrypt_block(ga);
        }
        Ss2022Cipher::Aes256Gcm | Ss2022Cipher::ChaCha20Poly1305 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|_| ZurvanError::Protocol("AES-256 key error".to_owned()))?;
            c.encrypt_block(ga);
        }
    }
    Ok(())
}

fn aes_ecb_decrypt_block(cipher: Ss2022Cipher, key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let ga = GenericArray::from_mut_slice(block);
    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let c = Aes128::new_from_slice(key)
                .map_err(|_| ZurvanError::Protocol("AES-128 key error".to_owned()))?;
            c.decrypt_block(ga);
        }
        Ss2022Cipher::Aes256Gcm | Ss2022Cipher::ChaCha20Poly1305 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|_| ZurvanError::Protocol("AES-256 key error".to_owned()))?;
            c.decrypt_block(ga);
        }
    }
    Ok(())
}

fn encode_socks_addr(dest: &Address) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match &dest.host {
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Host::Domain(d) => {
            let len = u8::try_from(d.len())
                .map_err(|_| ZurvanError::InvalidAddress("domain exceeds 255 bytes".to_owned()))?;
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(d.as_bytes());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dest.port.to_be_bytes());
    Ok(out)
}

fn decode_socks_addr(buf: &[u8]) -> Result<(Address, usize)> {
    let atyp = *buf
        .first()
        .ok_or_else(|| ZurvanError::Protocol("empty SOCKS address".to_owned()))?;
    let (host, pos) = match atyp {
        0x01 => {
            if buf.len() < 7 {
                return Err(ZurvanError::Protocol("truncated IPv4 address".to_owned()));
            }
            (
                Host::Ip(IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]))),
                5,
            )
        }
        0x03 => {
            let len = usize::from(
                *buf.get(1)
                    .ok_or_else(|| ZurvanError::Protocol("truncated domain length".to_owned()))?,
            );
            if buf.len() < 2 + len + 2 {
                return Err(ZurvanError::Protocol("truncated domain address".to_owned()));
            }
            let s = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 domain".to_owned()))?
                .to_owned();
            (Host::Domain(s), 2 + len)
        }
        0x04 => {
            if buf.len() < 19 {
                return Err(ZurvanError::Protocol("truncated IPv6 address".to_owned()));
            }
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(oct))), 17)
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported ATYP: {other:#x}"
            )));
        }
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Ok((Address { host, port }, pos + 2))
}

fn le_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0_u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
