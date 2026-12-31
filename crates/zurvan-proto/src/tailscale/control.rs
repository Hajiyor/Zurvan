use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{Address, BoxedStream, Dialer, Result, ZurvanError};
use zurvan_crypto::{NoiseIkInitiator, NoiseTransport, X25519Keypair};

pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
pub const TS2021_PROTOCOL_VERSION: u16 = 130;
pub const TS2021_MSG_HANDSHAKE_INIT: u8 = 1;
pub const TS2021_MSG_HANDSHAKE_RESP: u8 = 2;
pub const TS2021_MSG_TRANSPORT: u8 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleNodeState {
    pub machine_private_key: [u8; 32],
    pub node_private_key: [u8; 32],
    pub disco_private_key: [u8; 32],
}

impl TailscaleNodeState {
    pub fn generate() -> Self {
        let machine = X25519Keypair::generate();
        let node = X25519Keypair::generate();
        let disco = X25519Keypair::generate();
        Self {
            machine_private_key: *machine.secret_key().as_bytes(),
            node_private_key: *node.secret_key().as_bytes(),
            disco_private_key: *disco.secret_key().as_bytes(),
        }
    }

    pub fn load_or_generate(state_dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = state_dir else {
            return Ok(Self::generate());
        };
        let path = dir.join("zurvan-tailscale-state.json");
        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let parsed: Self = serde_json::from_str(&raw)
                .map_err(|e| ZurvanError::Protocol(format!("tailscale state parse: {e}")))?;
            return Ok(parsed);
        }
        std::fs::create_dir_all(dir)?;
        let fresh = Self::generate();
        let json = serde_json::to_string_pretty(&fresh)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale state encode: {e}")))?;
        std::fs::write(&path, json)?;
        Ok(fresh)
    }

    pub fn default_state_dir(control_url: &str) -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("APPDATA")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            })?;
        let host_slug: String = parse_control_url(control_url)
            .map_or_else(|_| "default".to_owned(), |(_, h, p)| format!("{h}_{p}"))
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Some(base.join("zurvan").join("tailscale").join(host_slug))
    }

    pub fn machine_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.machine_private_key).public_bytes()
    }

    pub fn node_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.node_private_key).public_bytes()
    }

    pub fn disco_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.disco_private_key).public_bytes()
    }
}

pub fn format_ts_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(prefix.len() + 64);
    hex.push_str(prefix);
    for b in key {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub fn parse_ts_key(raw: &str) -> Result<[u8; 32]> {
    let hex_part = raw.split_once(':').map_or(raw, |(_, rest)| rest).trim();
    if hex_part.len() != 64 {
        return Err(ZurvanError::Protocol(format!(
            "invalid tailscale key length: {}",
            hex_part.len()
        )));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in hex_part.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale key utf8: {e}")))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale key hex: {e}")))?;
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpNode {
    pub name: String,
    pub region_id: u16,
    pub host_name: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub derp_port: u16,
    pub stun_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpRegion {
    pub region_id: u16,
    pub region_code: String,
    pub region_name: String,
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpMap {
    pub regions: HashMap<u16, DerpRegion>,
}

impl DerpMap {
    pub fn pick_node(&self, preferred_region: u16) -> Option<&DerpNode> {
        if preferred_region != 0
            && let Some(region) = self.regions.get(&preferred_region)
            && let Some(node) = region.nodes.first()
        {
            return Some(node);
        }
        let mut ids: Vec<u16> = self.regions.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if let Some(node) = self.regions.get(&id).and_then(|r| r.nodes.first()) {
                return Some(node);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub id: u64,
    pub name: String,
    pub node_key: [u8; 32],
    pub disco_key: [u8; 32],
    pub addresses: Vec<IpAddr>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: u16,
    pub is_exit_node: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MagicDnsConfig {
    pub suffix: String,
    pub resolvers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetMap {
    pub self_addresses: Vec<IpAddr>,
    pub self_node_key: [u8; 32],
    pub peers: Vec<TailscalePeer>,
    pub derp_map: DerpMap,
    pub dns: MagicDnsConfig,
}

impl NetMap {
    pub fn resolve_magic_dns(&self, hostname: &str) -> Vec<IpAddr> {
        let needle = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let suffix = self.dns.suffix.trim_matches('.').to_ascii_lowercase();
        let short = if suffix.is_empty() {
            &needle
        } else {
            needle
                .strip_suffix(&format!(".{suffix}"))
                .unwrap_or(&needle)
        };
        for peer in &self.peers {
            let pname = peer.name.trim_end_matches('.').to_ascii_lowercase();
            let pshort = pname.split('.').next().unwrap_or(&pname);
            if pname == needle || pshort == short {
                return peer.addresses.clone();
            }
        }
        Vec::new()
    }

    pub fn select_peer_for_ip(
        &self,
        dst: IpAddr,
        exit_node: Option<&str>,
    ) -> Option<&TailscalePeer> {
        for peer in &self.peers {
            if peer.addresses.contains(&dst) {
                return Some(peer);
            }
        }
        for peer in &self.peers {
            if peer
                .allowed_ips
                .iter()
                .any(|net| net.prefix_len() > 0 && net.contains(&dst))
            {
                return Some(peer);
            }
        }
        if let Some(exit_selector) = exit_node {
            let sel = exit_selector.trim().to_ascii_lowercase();
            for peer in &self.peers {
                if !peer.is_exit_node {
                    continue;
                }
                let matches_name = peer.name.to_ascii_lowercase().starts_with(&sel);
                let matches_ip = peer.addresses.iter().any(|ip| ip.to_string() == sel);
                if matches_name || matches_ip {
                    return Some(peer);
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub version: u16,
    pub node_key: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub ephemeral: bool,
    pub advertise_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapRequest {
    pub version: u16,
    pub node_key: String,
    pub disco_key: String,
    pub stream: bool,
    pub endpoints: Vec<String>,
    pub home_derp: u16,
}

pub fn encode_ts2021_frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("ts2021 frame payload exceeds 65535 bytes".into()))?;
    let mut out = BytesMut::with_capacity(3 + payload.len());
    out.put_u8(msg_type);
    out.put_u16(len);
    out.put_slice(payload);
    Ok(out.to_vec())
}

pub fn decode_ts2021_frame(raw: &[u8]) -> Result<(u8, &[u8])> {
    if raw.len() < 3 {
        return Err(ZurvanError::Protocol("ts2021 frame truncated".into()));
    }
    let msg_type = raw[0];
    let len = usize::from(u16::from_be_bytes([raw[1], raw[2]]));
    if raw.len() < 3 + len {
        return Err(ZurvanError::Protocol(
            "ts2021 frame shorter than declared length".into(),
        ));
    }
    Ok((msg_type, &raw[3..3 + len]))
}

#[derive(Debug, Clone)]
pub struct TailscaleControlConfig {
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub ephemeral: bool,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
}

impl Default for TailscaleControlConfig {
    fn default() -> Self {
        Self {
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan".to_owned(),
            ephemeral: false,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        }
    }
}

impl TailscaleControlConfig {
    pub fn build_register_request(&self, state: &TailscaleNodeState) -> RegisterRequest {
        let mut routes = self.advertise_routes.clone();
        if self.advertise_exit_node {
            if !routes.iter().any(|r| r == "0.0.0.0/0") {
                routes.push("0.0.0.0/0".to_owned());
            }
            if !routes.iter().any(|r| r == "::/0") {
                routes.push("::/0".to_owned());
            }
        }
        RegisterRequest {
            version: TS2021_PROTOCOL_VERSION,
            node_key: format_ts_key("nodekey:", &state.node_public_key()),
            auth_key: self.auth_key.clone(),
            hostname: self.hostname.clone(),
            ephemeral: self.ephemeral,
            advertise_routes: routes,
        }
    }

    pub fn build_map_request(
        &self,
        state: &TailscaleNodeState,
        endpoints: Vec<String>,
        home_derp: u16,
    ) -> MapRequest {
        MapRequest {
            version: TS2021_PROTOCOL_VERSION,
            node_key: format_ts_key("nodekey:", &state.node_public_key()),
            disco_key: format_ts_key("discokey:", &state.disco_public_key()),
            stream: true,
            endpoints,
            home_derp,
        }
    }
}

pub fn parse_control_url(url: &str) -> Result<(bool, String, u16)> {
    let trimmed = url.trim().trim_end_matches('/');
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (true, trimmed)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(bracketed) = authority.strip_prefix('[') {
        if let Some((h, p)) = bracketed.split_once("]:") {
            let port = p
                .parse::<u16>()
                .map_err(|_| ZurvanError::Protocol(format!("invalid control port: {p}")))?;
            return Ok((is_https, h.to_owned(), port));
        }
        let h = bracketed.trim_end_matches(']');
        return Ok((is_https, h.to_owned(), if is_https { 443 } else { 80 }));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| ZurvanError::Protocol(format!("invalid control port: {p}")))?;
        return Ok((is_https, h.to_owned(), port));
    }
    Ok((
        is_https,
        authority.to_owned(),
        if is_https { 443 } else { 80 },
    ))
}

async fn dial_control_stream(
    control_url: &str,
    timeout: Duration,
    dialer: Option<&dyn Dialer>,
) -> Result<(BoxedStream, String)> {
    let (is_https, host, port) = parse_control_url(control_url)?;
    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let raw_stream: BoxedStream = if let Some(d) = dialer {
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            Address::from_ip(ip, port)
        } else {
            Address::from_domain(host.clone(), port)
        };
        tokio::time::timeout(timeout, d.dial_tcp(&target))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "tailscale_control_dialer",
                duration: timeout,
            })??
    } else {
        Box::new(zurvan_net::connect_tcp_host(&host, port, timeout).await?)
    };
    if !is_https {
        return Ok((raw_stream, host_header));
    }
    let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions {
        alpn: vec![b"http/1.1".to_vec()],
    });
    let tls = tokio::time::timeout(timeout, utls.connect(raw_stream, &host))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "tailscale_control_tls",
            duration: timeout,
        })??;
    Ok((Box::new(tls), host_header))
}

pub async fn fetch_control_public_key(control_url: &str, timeout: Duration) -> Result<[u8; 32]> {
    fetch_control_public_key_with_dialer(control_url, timeout, None).await
}

pub async fn fetch_control_public_key_with_dialer(
    control_url: &str,
    timeout: Duration,
    dialer: Option<&dyn Dialer>,
) -> Result<[u8; 32]> {
    let (mut stream, host_header) = dial_control_stream(control_url, timeout, dialer).await?;
    let req = format!(
        "GET /key?v={TS2021_PROTOCOL_VERSION} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ZurvanError::Protocol("malformed /key HTTP response".into()))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    if !head.contains(" 200 ") {
        let first = head.lines().next().unwrap_or("unknown");
        return Err(ZurvanError::Protocol(format!(
            "control /key failed: {first}"
        )));
    }
    let body = &raw[sep + 4..];
    let val: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| ZurvanError::Protocol(format!("control /key JSON: {e}")))?;
    let pub_str = val
        .get("publicKey")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ZurvanError::Protocol("control /key missing publicKey".into()))?;
    parse_ts_key(pub_str)
}

pub struct Ts2021NoiseStream<S> {
    inner: S,
    transport: NoiseTransport,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
}

impl<S> std::fmt::Debug for Ts2021NoiseStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ts2021NoiseStream").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Ts2021NoiseStream<S> {
    pub async fn connect(
        mut inner: S,
        host_header: &str,
        state: &TailscaleNodeState,
        control_public_key: [u8; 32],
    ) -> Result<Self> {
        let prologue = format!("Tailscale Control Protocol v{TS2021_PROTOCOL_VERSION}");
        let client_static = X25519Keypair::from_secret_bytes(state.machine_private_key);
        let mut init =
            NoiseIkInitiator::new(prologue.as_bytes(), client_static, control_public_key);
        let msg1 = init.write_message_1(&[])?;
        let mut init_frame = Vec::with_capacity(5 + msg1.len());
        init_frame.extend_from_slice(&TS2021_PROTOCOL_VERSION.to_be_bytes());
        init_frame.push(TS2021_MSG_HANDSHAKE_INIT);
        init_frame.extend_from_slice(&(msg1.len() as u16).to_be_bytes());
        init_frame.extend_from_slice(&msg1);
        let handshake_b64 = STANDARD.encode(&init_frame);

        let upgrade_req = format!(
            "POST /ts2021 HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\nX-Tailscale-Handshake: {handshake_b64}\r\n\r\n"
        );
        inner.write_all(upgrade_req.as_bytes()).await?;
        inner.flush().await?;

        let mut head_buf = Vec::with_capacity(512);
        let mut tmp = [0_u8; 512];
        let header_end = loop {
            let n = inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("ts2021 EOF before 101 response"));
            }
            head_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if head_buf.len() > 16 * 1024 {
                return Err(ZurvanError::Protocol(
                    "ts2021 HTTP headers too large".into(),
                ));
            }
        };
        let status_line = String::from_utf8_lossy(&head_buf[..header_end])
            .lines()
            .next()
            .unwrap_or("")
            .to_owned();
        if !status_line.contains(" 101 ") {
            return Err(ZurvanError::Protocol(format!(
                "ts2021 upgrade rejected: {status_line}"
            )));
        }

        let mut leftover = BytesMut::from(&head_buf[header_end..]);
        while leftover.len() < 3 {
            let mut b = [0_u8; 256];
            let n = inner.read(&mut b).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("ts2021 EOF during handshake header"));
            }
            leftover.extend_from_slice(&b[..n]);
        }
        let resp_type = leftover[0];
        let resp_len = usize::from(u16::from_be_bytes([leftover[1], leftover[2]]));
        while leftover.len() < 3 + resp_len {
            let mut b = [0_u8; 512];
            let n = inner.read(&mut b).await?;
            if n == 0 {
                return Err(ZurvanError::Closed("ts2021 EOF during handshake body"));
            }
            leftover.extend_from_slice(&b[..n]);
        }
        let resp_body = leftover.split_to(3 + resp_len);
        if resp_type != TS2021_MSG_HANDSHAKE_RESP {
            let err_txt = String::from_utf8_lossy(&resp_body[3..]);
            return Err(ZurvanError::Protocol(format!(
                "ts2021 handshake error type={resp_type}: {err_txt}"
            )));
        }
        let (_payload, mut transport) = init.read_message_2(&resp_body[3..])?;
        transport.set_big_endian_nonce(true);

        let mut stream = Self {
            inner,
            transport,
            read_raw: leftover,
            read_plain: BytesMut::new(),
            write_buf: BytesMut::new(),
        };
        stream.consume_optional_early_noise().await?;
        Ok(stream)
    }

    async fn consume_optional_early_noise(&mut self) -> Result<()> {
        let mut head = [0_u8; 9];
        self.read_exact(&mut head).await?;
        if &head[..5] == b"\xff\xff\xffTS" {
            let len = usize::try_from(u32::from_be_bytes([head[5], head[6], head[7], head[8]]))
                .map_err(|_| ZurvanError::Protocol("ts2021 EarlyNoise length overflow".into()))?;
            if len > 256 * 1024 {
                return Err(ZurvanError::LimitExceeded(
                    "ts2021 EarlyNoise payload too large".into(),
                ));
            }
            let mut skip = vec![0_u8; len];
            if len > 0 {
                self.read_exact(&mut skip).await?;
            }
        } else {
            let mut combined = BytesMut::with_capacity(9 + self.read_plain.len());
            combined.extend_from_slice(&head);
            combined.extend_from_slice(&self.read_plain);
            self.read_plain = combined;
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Ts2021NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.read_plain.is_empty() {
                let take = self.read_plain.len().min(buf.remaining());
                let chunk = self.read_plain.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if self.read_raw.len() >= 3 {
                let msg_type = self.read_raw[0];
                let frame_len =
                    usize::from(u16::from_be_bytes([self.read_raw[1], self.read_raw[2]]));
                if self.read_raw.len() >= 3 + frame_len {
                    let frame = self.read_raw.split_to(3 + frame_len);
                    if msg_type != TS2021_MSG_TRANSPORT {
                        return Poll::Ready(Err(std::io::Error::other(format!(
                            "unexpected ts2021 transport frame type {msg_type}"
                        ))));
                    }
                    let plain = self
                        .transport
                        .decrypt_frame(&frame[3..])
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    self.read_plain.extend_from_slice(&plain);
                    continue;
                }
            }
            let mut tmp = [0_u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ts2021NoiseStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "ts2021 inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let take = buf.len().min(4096);
        let cipher = this
            .transport
            .encrypt_frame(&buf[..take])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let frame = encode_ts2021_frame(TS2021_MSG_TRANSPORT, &cipher)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        this.write_buf.extend_from_slice(&frame);
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "ts2021 flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn h2_json_post(
    client: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    body_json: Vec<u8>,
    read_single_len_prefixed: bool,
) -> Result<Vec<u8>> {
    let mut ready = client
        .clone()
        .ready()
        .await
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 ready: {e}")))?;
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("http://unused{path}"))
        .header("content-type", "application/json")
        .body(())
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 req build: {e}")))?;
    let (resp_fut, mut send) = ready
        .send_request(req, false)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 send_request: {e}")))?;
    send.send_data(Bytes::from(body_json), true)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 send_data: {e}")))?;
    let resp = resp_fut
        .await
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 response: {e}")))?;
    if !resp.status().is_success() {
        return Err(ZurvanError::Protocol(format!(
            "ts2021 {path} returned HTTP {}",
            resp.status()
        )));
    }
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk_res) = body.data().await {
        let chunk =
            chunk_res.map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 read body: {e}")))?;
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        if read_single_len_prefixed && out.len() >= 4 {
            let msg_len = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
            if out.len() >= 4 + msg_len {
                return Ok(out[4..4 + msg_len].to_vec());
            }
        }
    }
    if read_single_len_prefixed && out.len() >= 4 {
        let msg_len = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
        if out.len() >= 4 + msg_len {
            return Ok(out[4..4 + msg_len].to_vec());
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
pub fn parse_map_response_json(raw: &[u8], self_node_key: [u8; 32]) -> Result<NetMap> {
    let v: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 map response JSON: {e}")))?;
    let mut self_addresses = Vec::new();
    if let Some(arr) = v
        .pointer("/Node/Addresses")
        .and_then(serde_json::Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(net) = s.parse::<ipnet::IpNet>() {
                    self_addresses.push(net.addr());
                } else if let Ok(ip) = s.parse::<IpAddr>() {
                    self_addresses.push(ip);
                }
            }
        }
    }
    let mut peers = Vec::new();
    if let Some(arr) = v.get("Peers").and_then(serde_json::Value::as_array) {
        for p in arr {
            let id = p.get("ID").and_then(serde_json::Value::as_u64).unwrap_or(0);
            let name = p
                .get("Name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let Some(nk_str) = p.get("Key").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Ok(node_key) = parse_ts_key(nk_str) else {
                continue;
            };
            let disco_key = p
                .get("DiscoKey")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| parse_ts_key(s).ok())
                .unwrap_or([0; 32]);
            let mut addresses = Vec::new();
            if let Some(a) = p.get("Addresses").and_then(serde_json::Value::as_array) {
                for item in a {
                    if let Some(s) = item.as_str() {
                        if let Ok(net) = s.parse::<ipnet::IpNet>() {
                            addresses.push(net.addr());
                        } else if let Ok(ip) = s.parse::<IpAddr>() {
                            addresses.push(ip);
                        }
                    }
                }
            }
            let mut allowed_ips = Vec::new();
            let mut is_exit_node = false;
            if let Some(a) = p.get("AllowedIPs").and_then(serde_json::Value::as_array) {
                for item in a {
                    if let Some(s) = item.as_str()
                        && let Ok(net) = s.parse::<ipnet::IpNet>()
                    {
                        if net.prefix_len() == 0 {
                            is_exit_node = true;
                        }
                        allowed_ips.push(net);
                    }
                }
            }
            let mut endpoints = Vec::new();
            if let Some(a) = p.get("Endpoints").and_then(serde_json::Value::as_array) {
                for item in a {
                    if let Some(s) = item.as_str()
                        && let Ok(sa) = s.parse::<SocketAddr>()
                    {
                        endpoints.push(sa);
                    }
                }
            }
            let home_derp = p
                .get("DERP")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.rsplit_once(':'))
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .unwrap_or(0);
            peers.push(TailscalePeer {
                id,
                name,
                node_key,
                disco_key,
                addresses,
                allowed_ips,
                endpoints,
                home_derp,
                is_exit_node,
            });
        }
    }
    let mut derp_regions = HashMap::new();
    if let Some(regions_obj) = v
        .pointer("/DERPMap/Regions")
        .and_then(serde_json::Value::as_object)
    {
        for (id_key, region_val) in regions_obj {
            let region_id = region_val
                .get("RegionID")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| id_key.parse::<u16>().ok())
                .unwrap_or(0);
            if region_id == 0 {
                continue;
            }
            let region_code = region_val
                .get("RegionCode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let region_name = region_val
                .get("RegionName")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut nodes = Vec::new();
            if let Some(node_arr) = region_val
                .get("Nodes")
                .and_then(serde_json::Value::as_array)
            {
                for n in node_arr {
                    if n.get("STUNOnly")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let host_name = n
                        .get("HostName")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let ipv4 = n
                        .get("IPv4")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(str::to_owned);
                    let ipv6 = n
                        .get("IPv6")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(str::to_owned);
                    if host_name.is_empty() && ipv4.is_none() && ipv6.is_none() {
                        continue;
                    }
                    let derp_port = n
                        .get("DERPPort")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .filter(|&p| p != 0)
                        .unwrap_or(443);
                    let stun_port = n
                        .get("STUNPort")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(3478);
                    let name = n
                        .get("Name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    nodes.push(DerpNode {
                        name,
                        region_id,
                        host_name,
                        ipv4,
                        ipv6,
                        derp_port,
                        stun_port,
                    });
                }
            }
            if !nodes.is_empty() {
                derp_regions.insert(
                    region_id,
                    DerpRegion {
                        region_id,
                        region_code,
                        region_name,
                        nodes,
                    },
                );
            }
        }
    }
    let dns_suffix = v
        .pointer("/DNSConfig/Domains/0")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok(NetMap {
        self_addresses,
        self_node_key,
        peers,
        derp_map: DerpMap {
            regions: derp_regions,
        },
        dns: MagicDnsConfig {
            suffix: dns_suffix,
            resolvers: Vec::new(),
        },
    })
}

#[derive(Debug, Clone, Default)]
pub struct RegisterOutcome {
    pub machine_authorized: bool,
    pub auth_url: Option<String>,
    pub node_key_expired: bool,
    pub error: Option<String>,
}

pub fn parse_register_response_json(raw: &[u8]) -> Result<RegisterOutcome> {
    if raw.is_empty() {
        return Ok(RegisterOutcome {
            machine_authorized: true,
            ..RegisterOutcome::default()
        });
    }
    let v: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 register response JSON: {e}")))?;
    let machine_authorized = v
        .get("MachineAuthorized")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let auth_url = v
        .get("AuthURL")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let node_key_expired = v
        .get("NodeKeyExpired")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let error = v
        .get("Error")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok(RegisterOutcome {
        machine_authorized,
        auth_url,
        node_key_expired,
        error,
    })
}

pub async fn sync_control_plane_once(
    cfg: &TailscaleControlConfig,
    state: &TailscaleNodeState,
    endpoints: Vec<String>,
    timeout: Duration,
) -> Result<NetMap> {
    sync_control_plane_once_with_dialer(cfg, state, endpoints, timeout, None).await
}

#[allow(clippy::too_many_lines)]
pub async fn sync_control_plane_once_with_dialer(
    cfg: &TailscaleControlConfig,
    state: &TailscaleNodeState,
    endpoints: Vec<String>,
    timeout: Duration,
    dialer: Option<&dyn Dialer>,
) -> Result<NetMap> {
    let server_pub =
        fetch_control_public_key_with_dialer(&cfg.control_url, timeout, dialer).await?;
    let (io, host_header) = dial_control_stream(&cfg.control_url, timeout, dialer).await?;
    let noise_stream = Ts2021NoiseStream::connect(io, &host_header, state, server_pub).await?;
    let (mut h2_client, h2_conn) = h2::client::handshake(noise_stream)
        .await
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 h2 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut routes = cfg.advertise_routes.clone();
    if cfg.advertise_exit_node {
        if !routes.iter().any(|r| r == "0.0.0.0/0") {
            routes.push("0.0.0.0/0".to_owned());
        }
        if !routes.iter().any(|r| r == "::/0") {
            routes.push("::/0".to_owned());
        }
    }
    let reg_body = serde_json::json!({
        "Version": TS2021_PROTOCOL_VERSION,
        "NodeKey": format_ts_key("nodekey:", &state.node_public_key()),
        "Auth": cfg.auth_key.as_ref().map(|k| serde_json::json!({ "AuthKey": k })),
        "Ephemeral": cfg.ephemeral,
        "Hostinfo": {
            "Hostname": cfg.hostname,
            "OS": std::env::consts::OS,
            "RoutableIPs": routes,
        }
    });
    let reg_bytes = serde_json::to_vec(&reg_body)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 register encode: {e}")))?;
    let reg_resp_raw = h2_json_post(&mut h2_client, "/machine/register", reg_bytes, false).await?;
    let mut reg_outcome = parse_register_response_json(&reg_resp_raw)?;
    if let Some(err_msg) = reg_outcome.error {
        return Err(ZurvanError::Protocol(format!(
            "ts2021 register rejected: {err_msg}"
        )));
    }
    if !reg_outcome.machine_authorized
        && let Some(auth_url) = reg_outcome.auth_url.clone()
    {
        tracing::warn!(
            auth_url = %auth_url,
            "Tailscale interactive login required; waiting for browser authorization"
        );
        let deadline = Instant::now() + Duration::from_secs(300);
        while !reg_outcome.machine_authorized {
            if Instant::now() >= deadline {
                return Err(ZurvanError::Timeout {
                    operation: "tailscale_interactive_login",
                    duration: Duration::from_secs(300),
                });
            }
            let followup_body = serde_json::json!({
                "Version": TS2021_PROTOCOL_VERSION,
                "NodeKey": format_ts_key("nodekey:", &state.node_public_key()),
                "Followup": auth_url,
                "Ephemeral": cfg.ephemeral,
                "Hostinfo": {
                    "Hostname": cfg.hostname,
                    "OS": std::env::consts::OS,
                    "RoutableIPs": routes,
                }
            });
            let followup_bytes = serde_json::to_vec(&followup_body)
                .map_err(|e| ZurvanError::Protocol(format!("ts2021 followup encode: {e}")))?;
            match tokio::time::timeout(
                Duration::from_secs(45),
                h2_json_post(&mut h2_client, "/machine/register", followup_bytes, false),
            )
            .await
            {
                Ok(Ok(raw)) => {
                    reg_outcome = parse_register_response_json(&raw)?;
                    if let Some(err_msg) = reg_outcome.error {
                        return Err(ZurvanError::Protocol(format!(
                            "ts2021 login rejected: {err_msg}"
                        )));
                    }
                    if !reg_outcome.machine_authorized {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
        tracing::info!("Tailscale login authorized");
    }

    let map_body = serde_json::json!({
        "Version": TS2021_PROTOCOL_VERSION,
        "NodeKey": format_ts_key("nodekey:", &state.node_public_key()),
        "DiscoKey": format_ts_key("discokey:", &state.disco_public_key()),
        "Stream": true,
        "KeepAlive": false,
        "Compress": "",
        "Endpoints": endpoints,
        "Hostinfo": {
            "Hostname": cfg.hostname,
            "OS": std::env::consts::OS,
            "RoutableIPs": routes,
        }
    });
    let map_bytes = serde_json::to_vec(&map_body)
        .map_err(|e| ZurvanError::Protocol(format!("ts2021 map encode: {e}")))?;
    let map_resp = h2_json_post(&mut h2_client, "/machine/map", map_bytes, true).await?;
    parse_map_response_json(&map_resp, state.node_public_key())
}
