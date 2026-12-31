use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Outbound, ProxyStream, Result,
    SessionMeta, ZurvanError,
};
use zurvan_crypto::{AeadAlgorithm, AeadCipher};

use crate::ss2022::{Ss2022Cipher, decode_psk, derive_session_subkey};

const MAX_SS_PAYLOAD_CHUNK: usize = 0x3FFF;
const SS_REPLAY_FILTER_CAP: usize = 8192;
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;

struct SsSaltReplayFilter {
    seen: HashSet<Vec<u8>>,
    order: VecDeque<Vec<u8>>,
    capacity: usize,
}

impl SsSaltReplayFilter {
    fn new(capacity: usize) -> Self {
        Self {
            seen: HashSet::with_capacity(capacity.min(1024)),
            order: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
        }
    }

    fn contains(&self, salt: &[u8]) -> bool {
        self.seen.contains(salt)
    }

    fn check_and_insert(&mut self, salt: &[u8]) -> bool {
        if self.seen.contains(salt) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        let owned = salt.to_vec();
        self.seen.insert(owned.clone());
        self.order.push_back(owned);
        true
    }
}

fn global_salt_replay_filter() -> &'static Mutex<SsSaltReplayFilter> {
    static FILTER: OnceLock<Mutex<SsSaltReplayFilter>> = OnceLock::new();
    FILTER.get_or_init(|| Mutex::new(SsSaltReplayFilter::new(SS_REPLAY_FILTER_CAP)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowsocksMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl ShadowsocksMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported Shadowsocks cipher '{other}'"
            ))),
        }
    }

    pub const fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    const fn aead_alg(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm | Self::Ss2022Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20IetfPoly1305 | Self::Ss2022ChaCha20Poly1305 => {
                AeadAlgorithm::ChaCha20Poly1305
            }
        }
    }

    pub(crate) fn as_ss2022(self) -> Option<Ss2022Cipher> {
        match self {
            Self::Ss2022Aes128Gcm => Some(Ss2022Cipher::Aes128Gcm),
            Self::Ss2022Aes256Gcm => Some(Ss2022Cipher::Aes256Gcm),
            Self::Ss2022ChaCha20Poly1305 => Some(Ss2022Cipher::ChaCha20Poly1305),
            _ => None,
        }
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

pub fn derive_classic_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut out = vec![0_u8; key_len];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| ZurvanError::Protocol("HKDF-SHA1 expand failed".to_owned()))?;
    Ok(out)
}

pub fn encode_ss_address(dest: &Address) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    match &dest.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len())
                .map_err(|_| ZurvanError::InvalidAddress("domain exceeds 255 bytes".to_owned()))?;
            buf.push(0x03);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&dest.port.to_be_bytes());
    Ok(buf)
}

pub fn decode_ss_address(buf: &[u8]) -> Result<(Address, usize)> {
    if buf.is_empty() {
        return Err(ZurvanError::Protocol("truncated SS address".to_owned()));
    }
    match buf[0] {
        0x01 => {
            if buf.len() < 7 {
                return Err(ZurvanError::Protocol(
                    "truncated SS IPv4 address".to_owned(),
                ));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                Address::from_socket_addr(std::net::SocketAddr::new(IpAddr::V4(ip), port)),
                7,
            ))
        }
        0x03 => {
            if buf.len() < 2 {
                return Err(ZurvanError::Protocol("truncated SS domain len".to_owned()));
            }
            let dlen = usize::from(buf[1]);
            if buf.len() < 2 + dlen + 2 {
                return Err(ZurvanError::Protocol("truncated SS domain".to_owned()));
            }
            let dom = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| ZurvanError::InvalidAddress("invalid UTF-8 SS domain".to_owned()))?;
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Ok((Address::from_domain(dom.to_owned(), port), 4 + dlen))
        }
        0x04 => {
            if buf.len() < 19 {
                return Err(ZurvanError::Protocol(
                    "truncated SS IPv6 address".to_owned(),
                ));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Address::from_socket_addr(std::net::SocketAddr::new(IpAddr::V6(ip), port)),
                19,
            ))
        }
        atyp => Err(ZurvanError::Protocol(format!(
            "unsupported SS address type 0x{atyp:02x}"
        ))),
    }
}

struct SsAeadState {
    cipher: AeadCipher,
    nonce: [u8; 12],
}

impl std::fmt::Debug for SsAeadState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsAeadState").finish_non_exhaustive()
    }
}

impl SsAeadState {
    fn new(alg: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        Ok(Self {
            cipher: AeadCipher::new(alg, key)?,
            nonce: [0_u8; 12],
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let cur = self.nonce;
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        cur
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.cipher.encrypt_in_place(&n, &[], &mut buf)?;
        Ok(buf)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let mut buf = ciphertext.to_vec();
        self.cipher.decrypt_in_place(&n, &[], &mut buf)?;
        Ok(buf)
    }
}

#[derive(Debug, Clone)]
pub struct ShadowsocksOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub method: String,
    pub password: String,
    pub connect_timeout: Duration,
}

pub struct ShadowsocksOutbound {
    config: ShadowsocksOutboundConfig,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    identity_psk: Option<Vec<u8>>,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for ShadowsocksOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksOutbound")
            .field("config", &self.config)
            .field("method", &self.method)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl ShadowsocksOutbound {
    pub fn new(config: ShadowsocksOutboundConfig) -> Result<Self> {
        let method = ShadowsocksMethod::parse(&config.method)?;
        let (identity_psk, master_key) = if let Some(c2022) = method.as_ss2022() {
            if let Some((ipsk_b64, upsk_b64)) = config.password.split_once(':') {
                (
                    Some(decode_psk(c2022, ipsk_b64)?),
                    decode_psk(c2022, upsk_b64)?,
                )
            } else {
                (None, decode_psk(c2022, &config.password)?)
            }
        } else {
            (None, evp_bytes_to_key(config.password.as_bytes(), method.key_len()))
        };
        Ok(Self {
            config,
            method,
            master_key,
            identity_psk,
            dialer: None,
        })
    }

    #[must_use]
    pub fn with_dialer(
        mut self,
        dialer: std::sync::Arc<dyn zurvan_common::Dialer>,
    ) -> Self {
        self.dialer = Some(dialer);
        self
    }

    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let stream = ShadowsocksTcpStream::connect_with_identity(
            tcp,
            self.method,
            &self.master_key,
            self.identity_psk.as_deref(),
            &meta.destination,
        )
        .await?;
        Ok(Box::new(stream))
    }
}

impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let server_addr = if let Ok(ip) = self.config.server.parse::<IpAddr>() {
                std::net::SocketAddr::new(ip, self.config.server_port)
            } else {
                let addrs = zurvan_net::resolve_host_cached(
                    &self.config.server,
                    self.config.server_port,
                    self.config.connect_timeout,
                )
                .await?;
                addrs[0]
            };
            let ss2022_codec = if let Some(c2022) = self.method.as_ss2022() {
                Some(Arc::new(crate::ss2022::Ss2022Codec::new(
                    c2022,
                    self.master_key.clone(),
                )?))
            } else {
                None
            };
            let udp_session_id = rand::random::<u64>();
            let transport = if let Some(dialer) = &self.dialer {
                let dest = if let Ok(ip) = self.config.server.parse::<IpAddr>() {
                    Address::from_ip(ip, self.config.server_port)
                } else {
                    Address::from_domain(self.config.server.clone(), self.config.server_port)
                };
                let conn = tokio::time::timeout(self.config.connect_timeout, dialer.dial_udp(&dest))
                    .await
                    .map_err(|_| ZurvanError::Timeout {
                        operation: "ss_detour_dial_udp",
                        duration: self.config.connect_timeout,
                    })??;
                SsUdpTransport::Detour {
                    conn,
                    server: dest,
                }
            } else {
                let bind_addr = if server_addr.is_ipv6() {
                    std::net::SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    std::net::SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
                };
                let sock = zurvan_net::UdpSocketFactory::new(zurvan_net::UdpSocketOptions {
                    fwmark: zurvan_net::default_outbound_fwmark(),
                    ..zurvan_net::UdpSocketOptions::default()
                })
                .bind_tokio(bind_addr)?;
                sock.connect(server_addr).await?;
                SsUdpTransport::Direct(sock)
            };
            Ok(Box::new(ShadowsocksUdpPacketConn {
                transport,
                method: self.method,
                master_key: self.master_key.clone(),
                identity_psk: self.identity_psk.clone(),
                ss2022_codec,
                udp_session_id,
                next_packet_id: AtomicU64::new(0),
            }) as BoxedPacketConn)
        })
    }
}

enum SsUdpTransport {
    Direct(tokio::net::UdpSocket),
    Detour {
        conn: BoxedPacketConn,
        server: Address,
    },
}

struct ShadowsocksUdpPacketConn {
    transport: SsUdpTransport,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    identity_psk: Option<Vec<u8>>,
    ss2022_codec: Option<Arc<crate::ss2022::Ss2022Codec>>,
    udp_session_id: u64,
    next_packet_id: AtomicU64,
}

impl zurvan_common::PacketConn for ShadowsocksUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut raw = vec![0_u8; 65_535];
            let n = match &self.transport {
                SsUdpTransport::Direct(sock) => sock.recv(&mut raw).await?,
                SsUdpTransport::Detour { conn, .. } => conn.recv_from(&mut raw).await?.0,
            };
            if let Some(codec) = &self.ss2022_codec {
                let (_sid, _pid, addr, payload) = codec.decode_udp_packet(&raw[..n])?;
                let copy_len = payload.len().min(buf.len());
                buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                return Ok((copy_len, addr));
            }
            let salt_len = self.method.key_len();
            if n <= salt_len + 16 {
                return Err(ZurvanError::Protocol(
                    "truncated Shadowsocks UDP datagram".to_owned(),
                ));
            }
            let salt = &raw[..salt_len];
            let subkey = derive_classic_subkey(&self.master_key, salt, salt_len)?;
            let cipher = AeadCipher::new(self.method.aead_alg(), &subkey)?;
            let mut plain = raw[salt_len..n].to_vec();
            cipher.decrypt_in_place(&[0_u8; 12], &[], &mut plain)?;
            let (addr, hdr_len) = decode_ss_address(&plain)?;
            let payload = &plain[hdr_len..];
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            Ok((copy_len, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let wire = if let Some(codec) = &self.ss2022_codec {
                let _ = &self.identity_psk;
                let pkt_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
                codec.encode_udp_packet(self.udp_session_id, pkt_id, target, buf)?
            } else {
                let salt_len = self.method.key_len();
                let mut salt = vec![0_u8; salt_len];
                rand::rngs::OsRng.fill_bytes(&mut salt);
                let subkey = derive_classic_subkey(&self.master_key, &salt, salt_len)?;
                let cipher = AeadCipher::new(self.method.aead_alg(), &subkey)?;
                let mut plain = encode_ss_address(target)?;
                plain.extend_from_slice(buf);
                cipher.encrypt_in_place(&[0_u8; 12], &[], &mut plain)?;
                let mut out = Vec::with_capacity(salt_len + plain.len());
                out.extend_from_slice(&salt);
                out.extend_from_slice(&plain);
                out
            };
            match &self.transport {
                SsUdpTransport::Direct(sock) => {
                    sock.send(&wire).await?;
                }
                SsUdpTransport::Detour { conn, server } => {
                    conn.send_to(&wire, server).await?;
                }
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        match &self.transport {
            SsUdpTransport::Direct(sock) => sock.local_addr().map_err(ZurvanError::Io),
            SsUdpTransport::Detour { conn, .. } => conn.local_addr(),
        }
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            match &self.transport {
                SsUdpTransport::Direct(_) => Ok(()),
                SsUdpTransport::Detour { conn, .. } => conn.close().await,
            }
        })
    }
}

#[derive(Debug)]
enum SsReadPhase {
    Salt { buf: Vec<u8>, pos: usize },
    RespFixed2022 { buf: Vec<u8>, pos: usize },
    ChunkLen { buf: [u8; 18], pos: usize },
    ChunkBody { buf: Vec<u8>, pos: usize },
}

#[derive(Debug)]
pub struct ShadowsocksTcpStream<S> {
    inner: S,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    req_salt: Vec<u8>,
    write_aead: SsAeadState,
    read_aead: Option<SsAeadState>,
    read_phase: SsReadPhase,
    plain_read_buf: BytesMut,
    wire_write_buf: BytesMut,
    pending_write_plain: usize,
    pending_resp_2022_salt: Option<Vec<u8>>,
}

impl<S: ProxyStream> ShadowsocksTcpStream<S> {
    pub async fn connect(
        stream: S,
        method: ShadowsocksMethod,
        master_key: &[u8],
        dest: &Address,
    ) -> Result<Self> {
        Self::connect_with_identity(stream, method, master_key, None, dest).await
    }

    pub async fn connect_with_identity(
        mut stream: S,
        method: ShadowsocksMethod,
        master_key: &[u8],
        identity_psk: Option<&[u8]>,
        dest: &Address,
    ) -> Result<Self> {
        let salt_len = method.key_len();
        let mut req_salt = vec![0_u8; salt_len];
        rand::rngs::OsRng.fill_bytes(&mut req_salt);

        let subkey = if let Some(c2022) = method.as_ss2022() {
            derive_session_subkey(c2022, master_key, &req_salt)
        } else {
            derive_classic_subkey(master_key, &req_salt, salt_len)?
        };
        let mut write_aead = SsAeadState::new(method.aead_alg(), &subkey)?;
        let addr_bytes = encode_ss_address(dest)?;

        let mut init_wire = Vec::with_capacity(salt_len + addr_bytes.len() + 80);
        init_wire.extend_from_slice(&req_salt);

        if let Some(c2022) = method.as_ss2022()
            && let Some(ipsk) = identity_psk
        {
            let eih = crate::ss2022::Ss2022IdentityTable::encode_eih(
                c2022,
                ipsk,
                master_key,
                &req_salt,
            )?;
            init_wire.extend_from_slice(&eih);
        }

        if method.is_2022() {
            let pad_len: usize = 16;
            let mut var_hdr = Vec::with_capacity(addr_bytes.len() + 2 + pad_len);
            var_hdr.extend_from_slice(&addr_bytes);
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let mut pad = vec![0_u8; pad_len];
            rand::rngs::OsRng.fill_bytes(&mut pad);
            var_hdr.extend_from_slice(&pad);

            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut fixed_hdr = [0_u8; 11];
            fixed_hdr[0] = 0x00;
            fixed_hdr[1..9].copy_from_slice(&ts.to_be_bytes());
            fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let fixed_ct = write_aead.seal(&fixed_hdr)?;
            let var_ct = write_aead.seal(&var_hdr)?;
            init_wire.extend_from_slice(&fixed_ct);
            init_wire.extend_from_slice(&var_ct);
        } else {
            let len_ct = write_aead.seal(&(addr_bytes.len() as u16).to_be_bytes())?;
            let addr_ct = write_aead.seal(&addr_bytes)?;
            init_wire.extend_from_slice(&len_ct);
            init_wire.extend_from_slice(&addr_ct);
        }

        stream.write_all(&init_wire).await?;
        stream.flush().await?;

        Ok(Self {
            inner: stream,
            method,
            master_key: master_key.to_vec(),
            req_salt,
            write_aead,
            read_aead: None,
            read_phase: SsReadPhase::Salt {
                buf: vec![0_u8; salt_len],
                pos: 0,
            },
            plain_read_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_plain: 0,
            pending_resp_2022_salt: None,
        })
    }

    pub async fn accept(
        stream: S,
        method: ShadowsocksMethod,
        master_key: &[u8],
    ) -> Result<(Address, Self)> {
        let users = vec![("default".to_owned(), master_key.to_vec())];
        let (_user, dest, ss) = Self::accept_multi(stream, method, &users).await?;
        Ok((dest, ss))
    }

    #[allow(clippy::too_many_lines)]
    pub async fn accept_multi(
        mut stream: S,
        method: ShadowsocksMethod,
        users: &[(String, Vec<u8>)],
    ) -> Result<(String, Address, Self)> {
        if users.is_empty() {
            return Err(ZurvanError::Protocol(
                "Shadowsocks inbound has no configured users".to_owned(),
            ));
        }
        let salt_len = method.key_len();
        let mut client_salt = vec![0_u8; salt_len];
        stream.read_exact(&mut client_salt).await?;
        if let Ok(filter) = global_salt_replay_filter().lock()
            && filter.contains(&client_salt)
        {
            return Err(ZurvanError::Protocol(
                "Shadowsocks salt replay detected".to_owned(),
            ));
        }

        let mut resp_salt = vec![0_u8; salt_len];
        rand::rngs::OsRng.fill_bytes(&mut resp_salt);
        let mut plain_read_buf = BytesMut::new();
        let mut init_resp = Vec::with_capacity(salt_len + 64);
        init_resp.extend_from_slice(&resp_salt);

        let (matched_user, master_key, read_aead, write_aead, dest) = if method.is_2022() {
            let mut fixed_ct = [0_u8; 11 + 16];
            stream.read_exact(&mut fixed_ct).await?;
            let mut matched = None;
            for (uname, key) in users {
                let read_subkey = if let Some(c2022) = method.as_ss2022() {
                    derive_session_subkey(c2022, key, &client_salt)
                } else {
                    continue;
                };
                if let Ok(mut candidate) = SsAeadState::new(method.aead_alg(), &read_subkey)
                    && let Ok(fixed) = candidate.open(&fixed_ct)
                    && fixed.len() == 11
                    && fixed[0] == 0x00
                {
                    matched = Some((uname.clone(), key.clone(), candidate, fixed));
                    break;
                }
            }
            if matched.is_none()
                && let Some(c2022) = method.as_ss2022()
                && let Some((_, server_ipsk)) = users.iter().find(|(n, _)| n == "default")
            {
                let mut id_table = crate::ss2022::Ss2022IdentityTable::new();
                for (uname, key) in users {
                    if uname != "default" {
                        id_table.insert(uname.clone(), key.clone());
                    }
                }
                let mut eih = [0_u8; 16];
                eih.copy_from_slice(&fixed_ct[..16]);
                if let Ok(Some((uname, upsk))) =
                    id_table.resolve_eih(c2022, server_ipsk, &eih, &client_salt)
                {
                    let mut real_fixed_ct = [0_u8; 11 + 16];
                    real_fixed_ct[..11].copy_from_slice(&fixed_ct[16..27]);
                    stream.read_exact(&mut real_fixed_ct[11..]).await?;
                    let read_subkey = derive_session_subkey(c2022, upsk, &client_salt);
                    if let Ok(mut candidate) = SsAeadState::new(method.aead_alg(), &read_subkey)
                        && let Ok(fixed) = candidate.open(&real_fixed_ct)
                        && fixed.len() == 11
                        && fixed[0] == 0x00
                    {
                        matched = Some((uname.to_owned(), upsk.to_vec(), candidate, fixed));
                    }
                }
            }
            let Some((uname, key, mut read_aead, fixed)) = matched else {
                return Err(ZurvanError::Protocol(
                    "SS-2022 authentication failed for all users".to_owned(),
                ));
            };
            let req_ts = u64::from_be_bytes([
                fixed[1], fixed[2], fixed[3], fixed[4], fixed[5], fixed[6], fixed[7], fixed[8],
            ]);
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if req_ts.abs_diff(now_ts) > SS2022_MAX_TIME_DIFF_SECS {
                return Err(ZurvanError::Protocol(
                    "SS-2022 request timestamp outside allowed window".to_owned(),
                ));
            }
            let write_subkey = method
                .as_ss2022()
                .map(|c2022| derive_session_subkey(c2022, &key, &resp_salt))
                .ok_or_else(|| ZurvanError::Protocol("missing SS-2022 cipher".to_owned()))?;
            let write_aead = SsAeadState::new(method.aead_alg(), &write_subkey)?;
            let var_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
            let mut var_ct = vec![0_u8; var_len + 16];
            stream.read_exact(&mut var_ct).await?;
            let var_hdr = read_aead.open(&var_ct)?;
            let (addr, consumed) = decode_ss_address(&var_hdr)?;
            if consumed + 2 <= var_hdr.len() {
                let pad_len =
                    usize::from(u16::from_be_bytes([var_hdr[consumed], var_hdr[consumed + 1]]));
                let payload_start = consumed.saturating_add(2).saturating_add(pad_len);
                if payload_start < var_hdr.len() {
                    plain_read_buf.extend_from_slice(&var_hdr[payload_start..]);
                }
            }
            init_resp.clear();
            (uname, key, read_aead, write_aead, addr)
        } else {
            let mut len_ct = [0_u8; 18];
            stream.read_exact(&mut len_ct).await?;
            let mut matched = None;
            for (uname, key) in users {
                if let Ok(read_subkey) = derive_classic_subkey(key, &client_salt, salt_len)
                    && let Ok(mut candidate) = SsAeadState::new(method.aead_alg(), &read_subkey)
                    && let Ok(len_plain) = candidate.open(&len_ct)
                    && len_plain.len() == 2
                {
                    matched = Some((uname.clone(), key.clone(), candidate, len_plain));
                    break;
                }
            }
            let Some((uname, key, mut read_aead, len_plain)) = matched else {
                return Err(ZurvanError::Protocol(
                    "Shadowsocks authentication failed for all users".to_owned(),
                ));
            };
            let write_subkey = derive_classic_subkey(&key, &resp_salt, salt_len)?;
            let write_aead = SsAeadState::new(method.aead_alg(), &write_subkey)?;
            let payload_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
            let mut body_ct = vec![0_u8; payload_len + 16];
            stream.read_exact(&mut body_ct).await?;
            let body = read_aead.open(&body_ct)?;
            let (addr, consumed) = decode_ss_address(&body)?;
            if consumed < body.len() {
                plain_read_buf.extend_from_slice(&body[consumed..]);
            }
            (uname, key, read_aead, write_aead, addr)
        };
        if let Ok(mut filter) = global_salt_replay_filter().lock()
            && !filter.check_and_insert(&client_salt)
        {
            return Err(ZurvanError::Protocol(
                "Shadowsocks salt replay detected".to_owned(),
            ));
        }

        let pending_resp_2022_salt = if method.is_2022() {
            Some(resp_salt)
        } else {
            stream.write_all(&init_resp).await?;
            stream.flush().await?;
            None
        };

        Ok((
            matched_user,
            dest,
            Self {
                inner: stream,
                method,
                master_key,
                req_salt: client_salt,
                write_aead,
                read_aead: Some(read_aead),
                read_phase: SsReadPhase::ChunkLen {
                    buf: [0_u8; 18],
                    pos: 0,
                },
                plain_read_buf,
                wire_write_buf: BytesMut::new(),
                pending_write_plain: 0,
                pending_resp_2022_salt,
            },
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowsocksTcpStream<S> {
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
                SsReadPhase::Salt { buf: sbuf, pos } => {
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
                            if *pos == sbuf.len() {
                                let key_len = this.method.key_len();
                                let subkey = if let Some(c2022) = this.method.as_ss2022() {
                                    derive_session_subkey(c2022, &this.master_key, sbuf)
                                } else {
                                    match derive_classic_subkey(&this.master_key, sbuf, key_len) {
                                        Ok(k) => k,
                                        Err(e) => {
                                            return Poll::Ready(Err(io::Error::other(
                                                e.to_string(),
                                            )));
                                        }
                                    }
                                };
                                match SsAeadState::new(this.method.aead_alg(), &subkey) {
                                    Ok(state) => this.read_aead = Some(state),
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::other(e.to_string())));
                                    }
                                }
                                if this.method.is_2022() {
                                    let resp_hdr_len = 1 + 8 + key_len + 2 + 16;
                                    this.read_phase = SsReadPhase::RespFixed2022 {
                                        buf: vec![0_u8; resp_hdr_len],
                                        pos: 0,
                                    };
                                } else {
                                    this.read_phase = SsReadPhase::ChunkLen {
                                        buf: [0_u8; 18],
                                        pos: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                SsReadPhase::RespFixed2022 { buf: rbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut rbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == rbuf.len() {
                                let ct = std::mem::take(rbuf);
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(&ct) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                let salt_len = this.method.key_len();
                                if plain.len() != 1 + 8 + salt_len + 2
                                    || plain[0] != 0x01
                                    || &plain[9..9 + salt_len] != this.req_salt.as_slice()
                                {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid SS-2022 server response header",
                                    )));
                                }
                                let resp_ts = u64::from_be_bytes([
                                    plain[1], plain[2], plain[3], plain[4], plain[5], plain[6],
                                    plain[7], plain[8],
                                ]);
                                let now_ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs();
                                if resp_ts.abs_diff(now_ts) > SS2022_MAX_TIME_DIFF_SECS {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SS-2022 response timestamp outside allowed window",
                                    )));
                                }
                                let init_len = usize::from(u16::from_be_bytes([
                                    plain[9 + salt_len],
                                    plain[10 + salt_len],
                                ]));
                                if init_len > 0 {
                                    this.read_phase = SsReadPhase::ChunkBody {
                                        buf: vec![0_u8; init_len + 16],
                                        pos: 0,
                                    };
                                } else {
                                    this.read_phase = SsReadPhase::ChunkLen {
                                        buf: [0_u8; 18],
                                        pos: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                SsReadPhase::ChunkLen { buf: lbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut lbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == 18 {
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(lbuf) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                let chunk_len =
                                    usize::from(u16::from_be_bytes([plain[0], plain[1]]) & 0x3FFF);
                                this.read_phase = SsReadPhase::ChunkBody {
                                    buf: vec![0_u8; chunk_len + 16],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                SsReadPhase::ChunkBody { buf: body_buf, pos } => {
                    let mut tmp = ReadBuf::new(&mut body_buf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Shadowsocks AEAD chunk",
                                )));
                            }
                            *pos += n;
                            if *pos == body_buf.len() {
                                let ct = std::mem::take(body_buf);
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(&ct) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                this.plain_read_buf.extend_from_slice(&plain);
                                this.read_phase = SsReadPhase::ChunkLen {
                                    buf: [0_u8; 18],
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

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowsocksTcpStream<S> {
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
            let chunk_len = buf.len().min(MAX_SS_PAYLOAD_CHUNK);
            if let Some(resp_salt) = this.pending_resp_2022_salt.take() {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut resp_fixed = Vec::with_capacity(1 + 8 + this.req_salt.len() + 2);
                resp_fixed.push(0x01);
                resp_fixed.extend_from_slice(&ts.to_be_bytes());
                resp_fixed.extend_from_slice(&this.req_salt);
                resp_fixed.extend_from_slice(&(chunk_len as u16).to_be_bytes());
                let fixed_ct = match this.write_aead.seal(&resp_fixed) {
                    Ok(c) => c,
                    Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                };
                let body_ct = match this.write_aead.seal(&buf[..chunk_len]) {
                    Ok(c) => c,
                    Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                };
                this.wire_write_buf
                    .reserve(resp_salt.len() + fixed_ct.len() + body_ct.len());
                this.wire_write_buf.extend_from_slice(&resp_salt);
                this.wire_write_buf.extend_from_slice(&fixed_ct);
                this.wire_write_buf.extend_from_slice(&body_ct);
                this.pending_write_plain = chunk_len;
            } else {
                let len_ct = match this.write_aead.seal(&(chunk_len as u16).to_be_bytes()) {
                    Ok(c) => c,
                    Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                };
                let body_ct = match this.write_aead.seal(&buf[..chunk_len]) {
                    Ok(c) => c,
                    Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                };
                this.wire_write_buf.reserve(len_ct.len() + body_ct.len());
                this.wire_write_buf.extend_from_slice(&len_ct);
                this.wire_write_buf.extend_from_slice(&body_ct);
                this.pending_write_plain = chunk_len;
            }
        }

        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on ShadowsocksTcpStream",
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
        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing ShadowsocksTcpStream",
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

impl<S: ProxyStream> ProxyStream for ShadowsocksTcpStream<S> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_classic_and_2022_shadowsocks_methods_and_derives_keys() {
        for m in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            let parsed = ShadowsocksMethod::parse(m).unwrap();
            assert!(parsed.key_len() == 16 || parsed.key_len() == 32);
        }

        let mk = evp_bytes_to_key(b"my-ss-password", 32);
        assert_eq!(mk.len(), 32);
        let sk = derive_classic_subkey(&mk, &[0x11_u8; 32], 32).unwrap();
        assert_eq!(sk.len(), 32);
    }
}
