use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockDecrypt as _, BlockEncrypt as _, KeyInit as _};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce, aead::Aead as _};
use bytes::{BufMut, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use md5::{Digest as _, Md5};
use rand::RngCore as _;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Outbound, ProxyStream, Result,
    SessionMeta, ZurvanError,
};
use zurvan_tls::{
    BrowserProfile, RealityClient, RealityClientConfig, TlsClient, TlsClientOptions,
    parse_short_id_hex,
};
use zurvan_transport::{
    AdaptivePaddingProfile, FragmentedStream, GrpcH2Stream, HttpUpgradeConfig, TcpHttpHeaderConfig,
    TcpHttpHeaderStream, WsConfig, WsStream, XhttpH2Stream, XhttpMode, default_tcp_fragment,
    httpupgrade_connect,
};

use crate::vless::{VlessSecurity, VlessTransport};

const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const VMESS_MAX_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmessSecurity {
    #[default]
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl VmessSecurity {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" | "zero" => Ok(Self::None),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported VMess security cipher '{other}'"
            ))),
        }
    }

    const fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::ChaCha20Poly1305 => 0x04,
            Self::None => 0x05,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VmessOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub cipher: VmessSecurity,
    pub security: VlessSecurity,
    pub transport: VlessTransport,
    pub connect_timeout: Duration,
}

pub struct VmessOutbound {
    config: VmessOutboundConfig,
    cmd_key: [u8; 16],
    tls_client: Option<TlsClient>,
    reality_client: Option<RealityClient>,
    dialer: Option<std::sync::Arc<dyn zurvan_common::Dialer>>,
}

impl std::fmt::Debug for VmessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessOutbound")
            .field("config", &self.config)
            .field("has_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

impl VmessOutbound {
    pub fn new(config: VmessOutboundConfig) -> Result<Self> {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

        let mut tls_client = None;
        let mut reality_client = None;

        match &config.security {
            VlessSecurity::None => {}
            VlessSecurity::Tls { alpn, insecure, .. } => {
                let tcp_alpn: Vec<Vec<u8>> = match &config.transport {
                    VlessTransport::Ws { .. } | VlessTransport::HttpUpgrade { .. } => {
                        vec![b"http/1.1".to_vec()]
                    }
                    _ => alpn
                        .iter()
                        .filter(|a| !a.eq_ignore_ascii_case("h3"))
                        .map(|a| a.as_bytes().to_vec())
                        .collect(),
                };
                tls_client = Some(TlsClient::new(TlsClientOptions {
                    alpn: tcp_alpn,
                    insecure: *insecure,
                    ..TlsClientOptions::default()
                })?);
            }
            VlessSecurity::Reality {
                server_name,
                public_key_b64,
                short_id_hex,
            } => {
                let decoded = URL_SAFE_NO_PAD
                    .decode(public_key_b64.trim())
                    .or_else(|_| URL_SAFE.decode(public_key_b64.trim()))
                    .or_else(|_| STANDARD.decode(public_key_b64.trim()))
                    .map_err(|e| {
                        ZurvanError::Protocol(format!("invalid REALITY public_key: {e}"))
                    })?;
                let server_public_key: [u8; 32] = decoded.try_into().map_err(|_| {
                    ZurvanError::Protocol("REALITY public_key must be 32 bytes".to_owned())
                })?;
                let short_id = if short_id_hex.is_empty() {
                    [0_u8; 8]
                } else {
                    parse_short_id_hex(short_id_hex)?
                };
                reality_client = Some(RealityClient::new(RealityClientConfig {
                    server_name: server_name.clone(),
                    public_key: server_public_key,
                    short_id,
                    fingerprint: BrowserProfile::ChromeLatest,
                    handshake_timeout: Duration::from_secs(10),
                }));
            }
        }

        let cmd_key = vmess_cmd_key(&config.uuid);
        Ok(Self {
            config,
            cmd_key,
            tls_client,
            reality_client,
            dialer: None,
        })
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: std::sync::Arc<dyn zurvan_common::Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    async fn dial_transport_stream(&self) -> Result<BoxedStream> {
        let tcp = crate::dial_tcp_or_detour(
            self.dialer.as_ref(),
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;
        let base_io: BoxedStream = if let Some(frag_cfg) = default_tcp_fragment() {
            Box::new(FragmentedStream::new(tcp, frag_cfg))
        } else {
            tcp
        };

        let secured: BoxedStream = match &self.config.security {
            VlessSecurity::None => base_io,
            VlessSecurity::Tls { server_name, .. } => {
                let client = self
                    .tls_client
                    .as_ref()
                    .ok_or_else(|| ZurvanError::Other("missing VMess TLS client".to_owned()))?;
                let sni = if server_name.is_empty() {
                    self.config.server.as_str()
                } else {
                    server_name.as_str()
                };
                Box::new(client.connect(base_io, sni).await?)
            }
            VlessSecurity::Reality { .. } => {
                let client = self
                    .reality_client
                    .as_ref()
                    .ok_or_else(|| ZurvanError::Other("missing VMess REALITY client".to_owned()))?;
                client.connect(base_io).await?
            }
        };

        let transport_stream: BoxedStream = match &self.config.transport {
            VlessTransport::Raw => secured,
            VlessTransport::Ws { path, host } => {
                let ws_cfg = WsConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                    use_tls: !matches!(self.config.security, VlessSecurity::None),
                    ..WsConfig::default()
                };
                Box::new(WsStream::connect(secured, &ws_cfg, &[]).await?)
            }
            VlessTransport::TcpHttp { path, host } => {
                let cfg = TcpHttpHeaderConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                };
                Box::new(TcpHttpHeaderStream::new(secured, &cfg))
            }
            VlessTransport::HttpUpgrade { path, host } => {
                let hu_cfg = HttpUpgradeConfig {
                    host: host.clone().unwrap_or_else(|| self.config.server.clone()),
                    path: path.clone(),
                    ..HttpUpgradeConfig::default()
                };
                Box::new(httpupgrade_connect(secured, &hu_cfg).await?)
            }
            VlessTransport::Grpc { service_name, host } => {
                let h = host.as_deref().unwrap_or(&self.config.server);
                Box::new(GrpcH2Stream::connect(secured, h, service_name).await?)
            }
            VlessTransport::Xhttp { path, host, mode } => {
                let h = host.as_deref().unwrap_or(&self.config.server);
                let pad = AdaptivePaddingProfile::default();
                let xmode = XhttpMode::parse(mode.as_deref());
                XhttpH2Stream::connect_mode(secured, h, path, xmode, &pad, None).await?
            }
        };
        Ok(transport_stream)
    }

    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let transport_stream = self.dial_transport_stream().await?;
        let stream = VmessClientStream::connect(
            transport_stream,
            self.cmd_key,
            self.config.cipher,
            &meta.destination,
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn dial_udp_inner(&self, meta: &SessionMeta) -> Result<BoxedPacketConn> {
        let transport_stream = self.dial_transport_stream().await?;
        let stream = VmessClientStream::connect_udp(
            transport_stream,
            self.cmd_key,
            self.config.cipher,
            &meta.destination,
        )
        .await?;
        Ok(Box::new(VmessPacketConn::new(
            Box::new(stream),
            meta.destination.clone(),
        )))
    }
}

pub struct VmessPacketConn {
    stream: tokio::sync::Mutex<BoxedStream>,
    destination: Address,
    local_addr: std::net::SocketAddr,
}

impl std::fmt::Debug for VmessPacketConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessPacketConn")
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl VmessPacketConn {
    pub fn new(stream: BoxedStream, destination: Address) -> Self {
        Self {
            stream: tokio::sync::Mutex::new(stream),
            destination,
            local_addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                0,
            ),
        }
    }
}

impl zurvan_common::PacketConn for VmessPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            let n = stream.read(buf).await.map_err(ZurvanError::Io)?;
            if n == 0 {
                return Err(ZurvanError::Closed("VMess UDP stream closed"));
            }
            Ok((n, self.destination.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            stream.write_all(buf).await.map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            let _ = stream.shutdown().await;
            Ok(())
        })
    }
}

impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(self.dial_tcp_inner(meta))
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(self.dial_udp_inner(meta))
    }
}

pub fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(VMESS_MAGIC);
    let digest = h.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_nested(path: &[&[u8]], msg: &[u8]) -> [u8; 32] {
        let Some((last, rest)) = path.split_last() else {
            return hmac_sha256(b"VMess AEAD KDF", msg);
        };
        let mut k_block = [0_u8; 64];
        if last.len() > 64 {
            let hashed = eval_nested(rest, last);
            k_block[..32].copy_from_slice(&hashed);
        } else {
            k_block[..last.len()].copy_from_slice(last);
        }
        let mut ipad = [0x36_u8; 64];
        let mut opad = [0x5c_u8; 64];
        for i in 0..64 {
            ipad[i] ^= k_block[i];
            opad[i] ^= k_block[i];
        }
        let mut inner_in = Vec::with_capacity(64 + msg.len());
        inner_in.extend_from_slice(&ipad);
        inner_in.extend_from_slice(msg);
        let inner_out = eval_nested(rest, &inner_in);

        let mut outer_in = Vec::with_capacity(64 + 32);
        outer_in.extend_from_slice(&opad);
        outer_in.extend_from_slice(&inner_out);
        eval_nested(rest, &outer_in)
    }

    eval_nested(path, key)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0_u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut res = [0_u8; 32];
    res.copy_from_slice(&out);
    res
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn create_auth_id(cmd_key: &[u8; 16], timestamp_secs: u64) -> [u8; 16] {
    let mut plain = [0_u8; 16];
    plain[..8].copy_from_slice(&timestamp_secs.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32_ieee(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let k = vmess_kdf(cmd_key, &[b"AES Auth ID Encryption"]);
    let mut k16 = [0_u8; 16];
    k16.copy_from_slice(&k[..16]);
    let cipher = Aes128::new(&k16.into());
    let mut block = aes::Block::from(plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&block);
    out
}

pub fn seal_vmess_aead_request(
    cmd_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    req_body_key: &[u8; 16],
    resp_auth_v: u8,
    cipher: VmessSecurity,
    destination: &Address,
) -> Result<Vec<u8>> {
    seal_vmess_aead_request_with_cmd(
        cmd_key,
        req_body_iv,
        req_body_key,
        resp_auth_v,
        cipher,
        0x01,
        destination,
    )
}

pub fn seal_vmess_aead_request_with_cmd(
    cmd_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    req_body_key: &[u8; 16],
    resp_auth_v: u8,
    cipher: VmessSecurity,
    command: u8,
    destination: &Address,
) -> Result<Vec<u8>> {
    let mut hdr = BytesMut::with_capacity(96);
    hdr.put_u8(1);
    hdr.put_slice(req_body_iv);
    hdr.put_slice(req_body_key);
    hdr.put_u8(resp_auth_v);
    hdr.put_u8(0x01);
    let pad_len = 0_u8;
    hdr.put_u8((pad_len << 4) | cipher.wire_byte());
    hdr.put_u8(0x00);
    hdr.put_u8(command);
    hdr.put_u16(destination.port);
    match &destination.host {
        Host::Ip(std::net::IpAddr::V4(v4)) => {
            hdr.put_u8(0x01);
            hdr.put_slice(&v4.octets());
        }
        Host::Domain(d) => {
            let db = d.as_bytes();
            if db.len() > 255 {
                return Err(ZurvanError::Protocol(
                    "VMess domain exceeds 255 bytes".into(),
                ));
            }
            hdr.put_u8(0x02);
            hdr.put_u8(db.len() as u8);
            hdr.put_slice(db);
        }
        Host::Ip(std::net::IpAddr::V6(v6)) => {
            hdr.put_u8(0x03);
            hdr.put_slice(&v6.octets());
        }
    }
    let checksum = fnv1a_32(&hdr);
    hdr.put_u32(checksum);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth_id = create_auth_id(cmd_key, now_secs);
    let mut nonce = [0_u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);

    let len_key = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
    );
    let len_iv = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
    );
    let len_aead = Aes128Gcm::new_from_slice(&len_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess len aead: {e}")))?;
    let hdr_len_bytes = u16::try_from(hdr.len())
        .map_err(|_| ZurvanError::Protocol("VMess header too large".into()))?
        .to_be_bytes();
    let enc_len = len_aead
        .encrypt(
            AesNonce::from_slice(&len_iv[..12]),
            aes_gcm::aead::Payload {
                msg: &hdr_len_bytes,
                aad: &auth_id,
            },
        )
        .map_err(|e| ZurvanError::Protocol(format!("vmess encrypt len: {e}")))?;

    let hdr_key = vmess_kdf(cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let hdr_iv = vmess_kdf(cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let hdr_aead = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess hdr aead: {e}")))?;
    let enc_hdr = hdr_aead
        .encrypt(
            AesNonce::from_slice(&hdr_iv[..12]),
            aes_gcm::aead::Payload {
                msg: &hdr,
                aad: &auth_id,
            },
        )
        .map_err(|e| ZurvanError::Protocol(format!("vmess encrypt hdr: {e}")))?;

    let mut wire = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&enc_hdr);
    Ok(wire)
}

enum VmessBodyCipher {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
    None,
}

impl std::fmt::Debug for VmessBodyCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
            Self::ChaCha20(_) => f.write_str("ChaCha20Poly1305"),
            Self::None => f.write_str("None"),
        }
    }
}

impl VmessBodyCipher {
    fn new(kind: VmessSecurity, key16: &[u8; 16]) -> Result<Self> {
        match kind {
            VmessSecurity::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(key16)
                    .map_err(|e| ZurvanError::Protocol(format!("vmess aes128gcm: {e}")))?;
                Ok(Self::Aes128Gcm(Box::new(c)))
            }
            VmessSecurity::ChaCha20Poly1305 => {
                let first = Md5::digest(key16);
                let second = Md5::digest(first);
                let mut k32 = [0_u8; 32];
                k32[..16].copy_from_slice(&first);
                k32[16..].copy_from_slice(&second);
                let c = ChaCha20Poly1305::new_from_slice(&k32)
                    .map_err(|e| ZurvanError::Protocol(format!("vmess chacha20: {e}")))?;
                Ok(Self::ChaCha20(Box::new(c)))
            }
            VmessSecurity::None => Ok(Self::None),
        }
    }

    fn encrypt(&self, iv16: &[u8; 16], count: u16, plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0_u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv16[2..12]);
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt(AesNonce::from_slice(&nonce), plain)
                .map_err(|_| io::Error::other("vmess aes-gcm encrypt failed")),
            Self::ChaCha20(c) => c
                .encrypt(ChaChaNonce::from_slice(&nonce), plain)
                .map_err(|_| io::Error::other("vmess chacha20 encrypt failed")),
            Self::None => Ok(plain.to_vec()),
        }
    }

    fn decrypt(&self, iv16: &[u8; 16], count: u16, ct: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0_u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv16[2..12]);
        match self {
            Self::Aes128Gcm(c) => c.decrypt(AesNonce::from_slice(&nonce), ct).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "vmess aes-gcm auth failed")
            }),
            Self::ChaCha20(c) => c.decrypt(ChaChaNonce::from_slice(&nonce), ct).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "vmess chacha20 auth failed")
            }),
            Self::None => Ok(ct.to_vec()),
        }
    }
}

#[derive(Debug)]
pub struct VmessClientStream<S> {
    inner: S,
    enc_cipher: VmessBodyCipher,
    dec_cipher: VmessBodyCipher,
    req_iv: [u8; 16],
    resp_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_auth_v: u8,
    resp_header_parsed: bool,
    tx_count: u16,
    rx_count: u16,
    write_buf: BytesMut,
    read_raw: BytesMut,
    read_plain: BytesMut,
    expected_chunk_len: Option<usize>,
}

impl<S: ProxyStream> VmessClientStream<S> {
    pub async fn connect(
        inner: S,
        cmd_key: [u8; 16],
        cipher: VmessSecurity,
        destination: &Address,
    ) -> Result<Self> {
        Self::connect_with_cmd(inner, cmd_key, cipher, 0x01, destination).await
    }

    pub async fn connect_udp(
        inner: S,
        cmd_key: [u8; 16],
        cipher: VmessSecurity,
        destination: &Address,
    ) -> Result<Self> {
        Self::connect_with_cmd(inner, cmd_key, cipher, 0x02, destination).await
    }

    async fn connect_with_cmd(
        mut inner: S,
        cmd_key: [u8; 16],
        cipher: VmessSecurity,
        command: u8,
        destination: &Address,
    ) -> Result<Self> {
        let mut req_iv = [0_u8; 16];
        let mut req_key = [0_u8; 16];
        let mut auth_v_buf = [0_u8; 1];
        rand::thread_rng().fill_bytes(&mut req_iv);
        rand::thread_rng().fill_bytes(&mut req_key);
        rand::thread_rng().fill_bytes(&mut auth_v_buf);
        let resp_auth_v = auth_v_buf[0];

        let wire_hdr = seal_vmess_aead_request_with_cmd(
            &cmd_key,
            &req_iv,
            &req_key,
            resp_auth_v,
            cipher,
            command,
            destination,
        )?;
        inner.write_all(&wire_hdr).await.map_err(ZurvanError::Io)?;
        inner.flush().await.map_err(ZurvanError::Io)?;

        let resp_key_full = Sha256::digest(req_key);
        let resp_iv_full = Sha256::digest(req_iv);
        let mut resp_key = [0_u8; 16];
        let mut resp_iv = [0_u8; 16];
        resp_key.copy_from_slice(&resp_key_full[..16]);
        resp_iv.copy_from_slice(&resp_iv_full[..16]);

        let enc_cipher = VmessBodyCipher::new(cipher, &req_key)?;
        let dec_cipher = VmessBodyCipher::new(cipher, &resp_key)?;

        Ok(Self {
            inner,
            enc_cipher,
            dec_cipher,
            req_iv,
            resp_iv,
            resp_key,
            resp_auth_v,
            resp_header_parsed: false,
            tx_count: 0,
            rx_count: 0,
            write_buf: BytesMut::new(),
            read_raw: BytesMut::with_capacity(8192),
            read_plain: BytesMut::new(),
            expected_chunk_len: None,
        })
    }

    #[cfg(test)]
    pub async fn read_all_for_test(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_to_end(&mut out).await.map_err(ZurvanError::Io)?;
        Ok(out)
    }
}

impl<S> VmessClientStream<S> {
    fn try_parse_resp_header(&mut self) -> io::Result<bool> {
        if self.read_raw.len() < 18 {
            return Ok(false);
        }
        let len_key = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
        let len_iv = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
        let len_aead = Aes128Gcm::new_from_slice(&len_key[..16])
            .map_err(|_| io::Error::other("vmess resp len cipher"))?;
        let plain_len = len_aead
            .decrypt(AesNonce::from_slice(&len_iv[..12]), &self.read_raw[..18])
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "vmess resp len auth failed")
            })?;
        if plain_len.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid vmess resp header length",
            ));
        }
        let hdr_len = usize::from(u16::from_be_bytes([plain_len[0], plain_len[1]]));
        let total = 18 + hdr_len + 16;
        if self.read_raw.len() < total {
            return Ok(false);
        }
        let full = self.read_raw.split_to(total);
        let hdr_key = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Key"]);
        let hdr_iv = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header IV"]);
        let hdr_aead = Aes128Gcm::new_from_slice(&hdr_key[..16])
            .map_err(|_| io::Error::other("vmess resp hdr cipher"))?;
        let plain_hdr = hdr_aead
            .decrypt(AesNonce::from_slice(&hdr_iv[..12]), &full[18..])
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "vmess resp hdr auth failed")
            })?;
        if plain_hdr.first().copied() != Some(self.resp_auth_v) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vmess response auth V mismatch",
            ));
        }
        self.resp_header_parsed = true;
        Ok(true)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let take = this.read_plain.len().min(buf.remaining());
                buf.put_slice(&this.read_plain.split_to(take));
                return Poll::Ready(Ok(()));
            }

            if !this.resp_header_parsed
                && let Err(err) = this.try_parse_resp_header()
            {
                return Poll::Ready(Err(err));
            }

            if this.resp_header_parsed {
                if this.expected_chunk_len.is_none() && this.read_raw.len() >= 2 {
                    let clen =
                        usize::from(u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]));
                    let _ = this.read_raw.split_to(2);
                    if clen == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.expected_chunk_len = Some(clen);
                }
                if let Some(clen) = this.expected_chunk_len
                    && this.read_raw.len() >= clen
                {
                    let ct = this.read_raw.split_to(clen);
                    this.expected_chunk_len = None;
                    let cnt = this.rx_count;
                    this.rx_count = this.rx_count.wrapping_add(1);
                    let plain = this.dec_cipher.decrypt(&this.resp_iv, cnt, &ct)?;
                    this.read_plain.extend_from_slice(&plain);
                    continue;
                }
            }

            let mut tmp = [0_u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(VMESS_MAX_CHUNK);
        let cnt = this.tx_count;
        this.tx_count = this.tx_count.wrapping_add(1);
        let ct = this.enc_cipher.encrypt(&this.req_iv, cnt, &buf[..take])?;
        let ct_len = u16::try_from(ct.len())
            .map_err(|_| io::Error::other("vmess encrypted chunk exceeds u16"))?;
        this.write_buf.put_u16(ct_len);
        this.write_buf.put_slice(&ct);

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VmessClientStream<S> {}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0_u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut b = [0_u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

#[derive(Debug, Clone)]
struct Shake128Mask {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
}

impl Shake128Mask {
    fn new(seed: &[u8]) -> Self {
        let mut state = [0_u64; 25];
        let mut block = [0_u8; 168];
        let mut offset = 0;
        while offset + 168 <= seed.len() {
            for (i, chunk) in seed[offset..offset + 168]
                .as_chunks::<8>()
                .0
                .iter()
                .enumerate()
            {
                state[i] ^= u64::from_le_bytes(*chunk);
            }
            keccak_f1600(&mut state);
            offset += 168;
        }
        let rem = seed.len() - offset;
        block[..rem].copy_from_slice(&seed[offset..]);
        block[rem] = 0x1F;
        block[167] |= 0x80;
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut state);
        let mut out = Self {
            state,
            buf: [0_u8; 168],
            pos: 0,
        };
        out.fill_buf();
        out
    }

    fn fill_buf(&mut self) {
        for i in 0..21 {
            self.buf[i * 8..(i + 1) * 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.pos = 0;
    }

    fn next_u16(&mut self) -> u16 {
        let b0 = self.next_u8();
        let b1 = self.next_u8();
        u16::from_be_bytes([b0, b1])
    }

    fn next_u8(&mut self) -> u8 {
        if self.pos >= 168 {
            keccak_f1600(&mut self.state);
            self.fill_buf();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }
}

pub struct VmessAcceptedRequest {
    pub destination: Address,
    pub user_idx: usize,
    pub is_udp: bool,
    pub stream: VmessServerStream<BoxedStream>,
}

impl std::fmt::Debug for VmessAcceptedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessAcceptedRequest")
            .field("destination", &self.destination)
            .field("user_idx", &self.user_idx)
            .field("is_udp", &self.is_udp)
            .finish_non_exhaustive()
    }
}

pub struct VmessServerStream<S> {
    inner: S,
    dec_cipher: VmessBodyCipher,
    enc_cipher: VmessBodyCipher,
    tag_len: usize,
    req_iv: [u8; 16],
    resp_iv: [u8; 16],
    resp_header: Option<Vec<u8>>,
    rx_mask: Option<Shake128Mask>,
    tx_mask: Option<Shake128Mask>,
    global_padding: bool,
    tx_count: u16,
    rx_count: u16,
    write_buf: BytesMut,
    read_raw: BytesMut,
    read_plain: BytesMut,
    expected_chunk: Option<(usize, usize)>,
    eof_reached: bool,
}

impl<S> std::fmt::Debug for VmessServerStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessServerStream")
            .field("tx_count", &self.tx_count)
            .field("rx_count", &self.rx_count)
            .field("global_padding", &self.global_padding)
            .finish_non_exhaustive()
    }
}

fn seal_vmess_resp_header(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    resp_auth_v: u8,
) -> Result<Vec<u8>> {
    let plain_hdr = [resp_auth_v, 0x00, 0x00, 0x00];
    let len_key = vmess_kdf(resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = vmess_kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let len_aead = Aes128Gcm::new_from_slice(&len_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess resp len aead: {e}")))?;
    let enc_len = len_aead
        .encrypt(
            AesNonce::from_slice(&len_iv[..12]),
            &4_u16.to_be_bytes()[..],
        )
        .map_err(|e| ZurvanError::Protocol(format!("vmess resp len encrypt: {e}")))?;

    let hdr_key = vmess_kdf(resp_key, &[b"AEAD Resp Header Key"]);
    let hdr_iv = vmess_kdf(resp_iv, &[b"AEAD Resp Header IV"]);
    let hdr_aead = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess resp hdr aead: {e}")))?;
    let enc_hdr = hdr_aead
        .encrypt(AesNonce::from_slice(&hdr_iv[..12]), &plain_hdr[..])
        .map_err(|e| ZurvanError::Protocol(format!("vmess resp hdr encrypt: {e}")))?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

const VMESS_AUTH_REPLAY_CAP: usize = 8192;

struct VmessAuthReplayFilter {
    seen: std::collections::HashSet<[u8; 16]>,
    order: std::collections::VecDeque<([u8; 16], std::time::Instant)>,
}

impl VmessAuthReplayFilter {
    fn new() -> Self {
        Self {
            seen: std::collections::HashSet::with_capacity(1024),
            order: std::collections::VecDeque::with_capacity(1024),
        }
    }

    fn contains(&mut self, auth_id: &[u8; 16]) -> bool {
        let now = std::time::Instant::now();
        while let Some((old_id, ts)) = self.order.front() {
            if now.saturating_duration_since(*ts) > Duration::from_secs(240) {
                let old = *old_id;
                self.order.pop_front();
                self.seen.remove(&old);
            } else {
                break;
            }
        }
        self.seen.contains(auth_id)
    }

    fn insert(&mut self, auth_id: [u8; 16]) -> bool {
        let now = std::time::Instant::now();
        while let Some((old_id, ts)) = self.order.front() {
            if now.saturating_duration_since(*ts) > Duration::from_secs(240)
                || self.order.len() >= VMESS_AUTH_REPLAY_CAP
            {
                let old = *old_id;
                self.order.pop_front();
                self.seen.remove(&old);
            } else {
                break;
            }
        }
        if !self.seen.insert(auth_id) {
            return false;
        }
        self.order.push_back((auth_id, now));
        true
    }
}

fn global_vmess_auth_filter() -> &'static std::sync::Mutex<VmessAuthReplayFilter> {
    static FILTER: std::sync::OnceLock<std::sync::Mutex<VmessAuthReplayFilter>> =
        std::sync::OnceLock::new();
    FILTER.get_or_init(|| std::sync::Mutex::new(VmessAuthReplayFilter::new()))
}

#[allow(clippy::too_many_lines)]
pub async fn accept_vmess_aead(
    mut stream: BoxedStream,
    user_uuids: &[[u8; 16]],
) -> Result<VmessAcceptedRequest> {
    let mut auth_id = [0_u8; 16];
    stream
        .read_exact(&mut auth_id)
        .await
        .map_err(ZurvanError::Io)?;
    if let Ok(mut filter) = global_vmess_auth_filter().lock()
        && filter.contains(&auth_id)
    {
        return Err(ZurvanError::Protocol("VMess AuthID replay detected".into()));
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut matched: Option<(usize, [u8; 16])> = None;
    for (idx, uuid) in user_uuids.iter().enumerate() {
        let cmd_key = vmess_cmd_key(uuid);
        let auth_key_full = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let cipher = Aes128::new_from_slice(&auth_key_full[..16])
            .map_err(|_| ZurvanError::Protocol("invalid VMess auth key".into()))?;
        let mut block = aes::Block::from(auth_id);
        cipher.decrypt_block(&mut block);
        let crc_actual = crc32_ieee(&block[..12]);
        let crc_wire = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
        if crc_actual != crc_wire {
            continue;
        }
        let ts = u64::from_be_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        if ts.abs_diff(now_secs) <= 120 {
            matched = Some((idx, cmd_key));
            break;
        }
    }

    let Some((user_idx, cmd_key)) = matched else {
        return Err(ZurvanError::Protocol("VMess AEAD AuthID mismatch".into()));
    };
    if let Ok(mut filter) = global_vmess_auth_filter().lock()
        && !filter.insert(auth_id)
    {
        return Err(ZurvanError::Protocol("VMess AuthID replay detected".into()));
    }

    let mut len_and_nonce = [0_u8; 26];
    stream
        .read_exact(&mut len_and_nonce)
        .await
        .map_err(ZurvanError::Io)?;
    let enc_len = &len_and_nonce[..18];
    let nonce = &len_and_nonce[18..26];

    let len_key = vmess_kdf(
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, nonce],
    );
    let len_iv = vmess_kdf(
        &cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, nonce],
    );
    let len_aead = Aes128Gcm::new_from_slice(&len_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess server len aead: {e}")))?;
    let plain_len = len_aead
        .decrypt(
            AesNonce::from_slice(&len_iv[..12]),
            aes_gcm::aead::Payload {
                msg: enc_len,
                aad: &auth_id,
            },
        )
        .map_err(|_| ZurvanError::Protocol("VMess header length auth failed".into()))?;
    if plain_len.len() != 2 {
        return Err(ZurvanError::Protocol("invalid VMess header length".into()));
    }
    let hdr_len = usize::from(u16::from_be_bytes([plain_len[0], plain_len[1]]));
    if !(42..=2048).contains(&hdr_len) {
        return Err(ZurvanError::Protocol(
            "VMess header length out of bounds".into(),
        ));
    }

    let mut enc_hdr = vec![0_u8; hdr_len + 16];
    stream
        .read_exact(&mut enc_hdr)
        .await
        .map_err(ZurvanError::Io)?;

    let hdr_key = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, nonce]);
    let hdr_iv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, nonce]);
    let hdr_aead = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .map_err(|e| ZurvanError::Protocol(format!("vmess server hdr aead: {e}")))?;
    let hdr = hdr_aead
        .decrypt(
            AesNonce::from_slice(&hdr_iv[..12]),
            aes_gcm::aead::Payload {
                msg: &enc_hdr,
                aad: &auth_id,
            },
        )
        .map_err(|_| ZurvanError::Protocol("VMess header auth failed".into()))?;

    if hdr.len() < 42 || hdr[0] != 1 {
        return Err(ZurvanError::Protocol("invalid VMess header version".into()));
    }
    let expected_fnv = fnv1a_32(&hdr[..hdr.len() - 4]);
    let wire_fnv = u32::from_be_bytes([
        hdr[hdr.len() - 4],
        hdr[hdr.len() - 3],
        hdr[hdr.len() - 2],
        hdr[hdr.len() - 1],
    ]);
    if expected_fnv != wire_fnv {
        return Err(ZurvanError::Protocol(
            "VMess header checksum mismatch".into(),
        ));
    }

    let mut req_iv = [0_u8; 16];
    let mut req_key = [0_u8; 16];
    req_iv.copy_from_slice(&hdr[1..17]);
    req_key.copy_from_slice(&hdr[17..33]);
    let resp_auth_v = hdr[33];
    let opt = hdr[34];
    let sec_byte = hdr[35] & 0x0F;
    let cmd = hdr[37];
    let port = u16::from_be_bytes([hdr[38], hdr[39]]);
    let addr_type = hdr[40];

    let host = match addr_type {
        0x01 => {
            if hdr.len() < 45 + 4 {
                return Err(ZurvanError::Protocol("VMess IPv4 header truncated".into()));
            }
            Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                hdr[41], hdr[42], hdr[43], hdr[44],
            )))
        }
        0x02 => {
            if hdr.len() < 42 + 4 {
                return Err(ZurvanError::Protocol(
                    "VMess domain header truncated".into(),
                ));
            }
            let dlen = usize::from(hdr[41]);
            if hdr.len() < 42 + dlen + 4 {
                return Err(ZurvanError::Protocol("VMess domain bytes truncated".into()));
            }
            let domain = std::str::from_utf8(&hdr[42..42 + dlen])
                .map_err(|_| ZurvanError::Protocol("invalid UTF-8 in VMess domain".into()))?;
            Host::Domain(domain.to_owned())
        }
        0x03 => {
            if hdr.len() < 57 + 4 {
                return Err(ZurvanError::Protocol("VMess IPv6 header truncated".into()));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&hdr[41..57]);
            Host::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported VMess address type {other}"
            )));
        }
    };

    let cipher = match sec_byte {
        0x03 => VmessSecurity::Aes128Gcm,
        0x04 => VmessSecurity::ChaCha20Poly1305,
        0x05 => VmessSecurity::None,
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported VMess cipher byte {other:#x}"
            )));
        }
    };
    let tag_len = match cipher {
        VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305 => 16,
        VmessSecurity::None => 0,
    };

    let resp_key_full = Sha256::digest(req_key);
    let resp_iv_full = Sha256::digest(req_iv);
    let mut resp_key = [0_u8; 16];
    let mut resp_iv = [0_u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_iv.copy_from_slice(&resp_iv_full[..16]);

    let dec_cipher = VmessBodyCipher::new(cipher, &req_key)?;
    let enc_cipher = VmessBodyCipher::new(cipher, &resp_key)?;
    let resp_header = seal_vmess_resp_header(&resp_key, &resp_iv, resp_auth_v)?;

    let chunk_masking = (opt & 0x04) != 0;
    let global_padding = (opt & 0x08) != 0;
    let rx_mask = chunk_masking.then(|| Shake128Mask::new(&req_iv));
    let tx_mask = chunk_masking.then(|| Shake128Mask::new(&resp_iv));

    Ok(VmessAcceptedRequest {
        destination: Address { host, port },
        user_idx,
        is_udp: cmd == 0x02,
        stream: VmessServerStream {
            inner: stream,
            dec_cipher,
            enc_cipher,
            tag_len,
            req_iv,
            resp_iv,
            resp_header: Some(resp_header),
            rx_mask,
            tx_mask,
            global_padding,
            tx_count: 0,
            rx_count: 0,
            write_buf: BytesMut::new(),
            read_raw: BytesMut::with_capacity(8192),
            read_plain: BytesMut::new(),
            expected_chunk: None,
            eof_reached: false,
        },
    })
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let take = this.read_plain.len().min(buf.remaining());
                buf.put_slice(&this.read_plain.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.eof_reached {
                return Poll::Ready(Ok(()));
            }

            if this.expected_chunk.is_none() && this.read_raw.len() >= 2 {
                let raw_len = u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]);
                let _ = this.read_raw.split_to(2);
                let (pad_len, wire_len) = if let Some(mask) = this.rx_mask.as_mut() {
                    let pad = if this.global_padding {
                        usize::from(mask.next_u16() % 64)
                    } else {
                        0
                    };
                    let lmask = mask.next_u16();
                    (pad, usize::from(raw_len ^ lmask))
                } else {
                    (0, usize::from(raw_len))
                };
                if wire_len < pad_len + this.tag_len {
                    this.eof_reached = true;
                    return Poll::Ready(Ok(()));
                }
                if wire_len == pad_len + this.tag_len {
                    this.eof_reached = true;
                    if wire_len == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                this.expected_chunk = Some((wire_len, pad_len));
            }

            if let Some((wire_len, pad_len)) = this.expected_chunk
                && this.read_raw.len() >= wire_len
            {
                let chunk = this.read_raw.split_to(wire_len);
                this.expected_chunk = None;
                let ct_len = wire_len - pad_len;
                let cnt = this.rx_count;
                this.rx_count = this.rx_count.wrapping_add(1);
                let plain = this
                    .dec_cipher
                    .decrypt(&this.req_iv, cnt, &chunk[..ct_len])?;
                if plain.is_empty() {
                    this.eof_reached = true;
                    return Poll::Ready(Ok(()));
                }
                this.read_plain.extend_from_slice(&plain);
                continue;
            }

            let mut tmp = [0_u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof_reached = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess server inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if let Some(hdr) = this.resp_header.take() {
            this.write_buf.extend_from_slice(&hdr);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(VMESS_MAX_CHUNK);
        let cnt = this.tx_count;
        this.tx_count = this.tx_count.wrapping_add(1);
        let ct = this.enc_cipher.encrypt(&this.resp_iv, cnt, &buf[..take])?;

        let (pad_len, wire_len) = if let Some(mask) = this.tx_mask.as_mut() {
            let pad = if this.global_padding {
                usize::from(mask.next_u16() % 64)
            } else {
                0
            };
            let lmask = mask.next_u16();
            let total = u16::try_from(ct.len() + pad)
                .map_err(|_| io::Error::other("vmess server chunk exceeds u16"))?;
            (pad, total ^ lmask)
        } else {
            let total = u16::try_from(ct.len())
                .map_err(|_| io::Error::other("vmess server chunk exceeds u16"))?;
            (0, total)
        };

        this.write_buf.put_u16(wire_len);
        this.write_buf.put_slice(&ct);
        if pad_len > 0 {
            let mut pad_bytes = [0_u8; 64];
            rand::thread_rng().fill_bytes(&mut pad_bytes[..pad_len]);
            this.write_buf.put_slice(&pad_bytes[..pad_len]);
        }

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess server flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VmessServerStream<S> {}
