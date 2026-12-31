use std::any::Any;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::Digest as _;
use blake2::digest::consts::U32;
use dashmap::DashMap;
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, CubicConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig,
    TransportConfig, UdpPoller, VarInt,
};
use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_net::{UdpSocketFactory, UdpSocketOptions};
use zurvan_tls::{SniCertResolver, pq_crypto_provider};

type Blake2b256 = blake2::Blake2b<U32>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuicCongestionControl {
    #[default]
    Bbr,
    Cubic,

    Brutal {
        target_bps: u64,
    },
}

#[derive(Debug, Clone)]
pub struct QuicOptions {
    pub congestion: QuicCongestionControl,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,

    pub udp_recv_buffer: usize,
    pub udp_send_buffer: usize,

    pub enable_datagrams: bool,
    pub alpn: Vec<Vec<u8>>,
    pub salamander_password: Option<String>,
    pub hop_ports: Vec<u16>,
    pub hop_interval: Duration,
    pub logical_server_port: u16,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            congestion: QuicCongestionControl::Bbr,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(10)),
            udp_recv_buffer: 4 * 1024 * 1024,
            udp_send_buffer: 4 * 1024 * 1024,
            enable_datagrams: true,
            alpn: vec![b"h3".to_vec()],
            salamander_password: None,
            hop_ports: Vec::new(),
            hop_interval: Duration::from_secs(30),
            logical_server_port: 0,
        }
    }
}

pub fn parse_port_hopping_spec(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in spec.split([',', ';', ' ']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                && start > 0
                && end > 0
            {
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                for p in lo..=hi {
                    ports.push(p);
                }
            }
        } else if let Ok(p) = trimmed.parse::<u16>()
            && p > 0
        {
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn salamander_derive_key(password: &[u8], salt: [u8; 8]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

#[derive(Debug)]
struct QuicUdpTransform {
    inner: Arc<dyn AsyncUdpSocket>,
    salamander_key: Option<Vec<u8>>,
    hop_ports: Vec<u16>,
    hop_interval: Duration,
    logical_server_port: u16,
    current_hop_port: AtomicU16,
    last_hop: Mutex<Instant>,
}

impl QuicUdpTransform {
    fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        salamander_password: Option<&str>,
        hop_ports: Vec<u16>,
        hop_interval: Duration,
        logical_server_port: u16,
    ) -> Self {
        let initial_port = if hop_ports.is_empty() {
            logical_server_port
        } else {
            let idx = rand::thread_rng().gen_range(0..hop_ports.len());
            hop_ports[idx]
        };
        let salamander_key = salamander_password
            .map(str::as_bytes)
            .filter(|b| !b.is_empty())
            .map(ToOwned::to_owned);
        Self {
            inner,
            salamander_key,
            hop_ports,
            hop_interval: hop_interval.max(Duration::from_secs(5)),
            logical_server_port,
            current_hop_port: AtomicU16::new(initial_port),
            last_hop: Mutex::new(Instant::now()),
        }
    }

    fn active_hop_port(&self) -> Option<u16> {
        if self.hop_ports.is_empty() {
            return None;
        }
        if let Ok(mut last) = self.last_hop.lock()
            && last.elapsed() >= self.hop_interval
        {
            let idx = rand::thread_rng().gen_range(0..self.hop_ports.len());
            let next = self.hop_ports[idx];
            self.current_hop_port.store(next, Ordering::Relaxed);
            *last = Instant::now();
            return Some(next);
        }
        Some(self.current_hop_port.load(Ordering::Relaxed))
    }
}

impl AsyncUdpSocket for QuicUdpTransform {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let mut destination = transmit.destination;
        if let Some(port) = self.active_hop_port()
            && port > 0
        {
            destination.set_port(port);
        }

        if let Some(ref pw) = self.salamander_key {
            let mut salt = [0_u8; 8];
            rand::thread_rng().fill_bytes(&mut salt);
            let key = salamander_derive_key(pw, salt);
            let mut obfs = Vec::with_capacity(8 + transmit.contents.len());
            obfs.extend_from_slice(&salt);
            for (idx, &b) in transmit.contents.iter().enumerate() {
                obfs.push(b ^ key[idx & 31]);
            }
            let rewritten = quinn::udp::Transmit {
                destination,
                ecn: transmit.ecn,
                contents: &obfs,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&rewritten)
        } else {
            let rewritten = quinn::udp::Transmit {
                destination,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&rewritten)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    if !self.hop_ports.is_empty() && self.logical_server_port > 0 {
                        meta[i].addr.set_port(self.logical_server_port);
                    }
                    if let Some(ref pw) = self.salamander_key {
                        let wire_len = meta[i].len;
                        let buf = &mut bufs[i];
                        if wire_len > 8 && wire_len <= buf.len() {
                            let mut salt = [0_u8; 8];
                            salt.copy_from_slice(&buf[..8]);
                            let key = salamander_derive_key(pw, salt);
                            let plain_len = wire_len - 8;
                            for j in 0..plain_len {
                                buf[j] = buf[j + 8] ^ key[j & 31];
                            }
                            meta[i].len = plain_len;
                            meta[i].stride = plain_len;
                        } else {
                            meta[i].len = 0;
                            meta[i].stride = 0;
                        }
                    }
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.salamander_key.is_some() || !self.hop_ports.is_empty() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.salamander_key.is_some() {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BrutalConfig {
    pub target_bps: u64,

    pub min_ack_rate: f64,
}

impl BrutalConfig {
    pub const fn from_mbps(mbps: u64) -> Self {
        Self {
            target_bps: (mbps.saturating_mul(1_000_000)) / 8,
            min_ack_rate: 0.20,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.target_bps,
            self.min_ack_rate,
            current_mtu,
        ))
    }
}

#[derive(Debug, Clone)]
struct QuicTransformSpec {
    salamander_password: Option<String>,
    hop_ports: Vec<u16>,
    hop_interval: Duration,
    logical_server_port: u16,
    udp_recv_buffer: usize,
    udp_send_buffer: usize,
}

fn transform_registry() -> &'static DashMap<SocketAddr, QuicTransformSpec> {
    static REG: OnceLock<DashMap<SocketAddr, QuicTransformSpec>> = OnceLock::new();
    REG.get_or_init(DashMap::new)
}

#[derive(Debug, Clone)]
pub struct BrutalController {
    target_bps: u64,
    min_ack_rate: f64,
    mtu: u64,
    acked_bytes: u64,
    lost_bytes: u64,
    rtt: Duration,
    window: u64,
}

impl BrutalController {
    pub fn new(target_bps: u64, min_ack_rate: f64, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let initial_window = (mtu * 32).max(target_bps / 10);
        Self {
            target_bps: target_bps.max(64 * 1024),
            min_ack_rate: min_ack_rate.clamp(0.25, 1.0),
            mtu,
            acked_bytes: 0,
            lost_bytes: 0,
            rtt: Duration::from_millis(50),
            window: initial_window,
        }
    }

    fn recompute_window(&mut self) {
        let total = self.acked_bytes.saturating_add(self.lost_bytes);
        let ack_rate = if total == 0 {
            1.0
        } else {
            (self.acked_bytes as f64 / total as f64).clamp(self.min_ack_rate, 1.0)
        };
        let max_bps = (self.target_bps as f64) * 2.0;
        let effective_bps = ((self.target_bps as f64) / ack_rate).min(max_bps);
        let rtt_secs = self.rtt.as_secs_f64().clamp(0.005, 1.0);

        let computed = (effective_bps * rtt_secs * 1.5) as u64;
        self.window = computed.clamp(
            self.mtu * 10,
            (self.target_bps.saturating_mul(2)).max(self.mtu * 32),
        );

        if total > 2 * 1024 * 1024 {
            self.acked_bytes /= 2;
            self.lost_bytes /= 2;
        }
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.acked_bytes = self.acked_bytes.saturating_add(bytes);
        self.rtt = rtt.get();
        self.recompute_window();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost_bytes = self.lost_bytes.saturating_add(lost_bytes);
        self.recompute_window();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu.max(1200));
        self.recompute_window();
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub fn build_transport_config(options: &QuicOptions) -> Result<Arc<TransportConfig>> {
    let mut cfg = TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(options.max_idle_timeout)
        .map_err(|_| ZurvanError::Protocol("QUIC idle timeout out of range".to_owned()))?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(options.keep_alive_interval);
    cfg.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));

    if options.enable_datagrams {
        cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        cfg.datagram_send_buffer_size(2 * 1024 * 1024);
    }

    cfg.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(1024));

    match options.congestion {
        QuicCongestionControl::Bbr => {
            cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        QuicCongestionControl::Cubic => {
            cfg.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        QuicCongestionControl::Brutal { target_bps } => {
            cfg.congestion_controller_factory(Arc::new(BrutalConfig {
                target_bps,
                min_ack_rate: 0.20,
            }));
        }
    }

    Ok(Arc::new(cfg))
}

pub fn bind_quic_server(
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    options: &QuicOptions,
) -> Result<Endpoint> {
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| ZurvanError::Protocol(format!("QUIC TLS1.3 server config: {err}")))?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    tls_cfg.alpn_protocols.clone_from(&options.alpn);
    tls_cfg.max_early_data_size = u32::MAX;

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|err| ZurvanError::Protocol(format!("QuicServerConfig error: {err}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_transport_config(options)?);

    let std_udp = UdpSocketFactory::new(UdpSocketOptions {
        reuse_addr: true,
        recv_buffer_size: Some(options.udp_recv_buffer),
        send_buffer_size: Some(options.udp_send_buffer),
        ..UdpSocketOptions::default()
    })
    .bind_std(bind_addr)?;

    if !options.hop_ports.is_empty() {
        tracing::warn!(
            hop_port_count = options.hop_ports.len(),
            "QUIC server-side hop_ports require external DNAT or multi-port binds"
        );
    }
    let runtime = quinn::default_runtime()
        .ok_or_else(|| ZurvanError::Other("no async runtime available for quinn".to_owned()))?;
    let endpoint = if options
        .salamander_password
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        let raw_sock = runtime.wrap_udp_socket(std_udp).map_err(ZurvanError::Io)?;
        let wrapped = Arc::new(QuicUdpTransform::new(
            raw_sock,
            options.salamander_password.as_deref(),
            Vec::new(),
            options.hop_interval,
            options.logical_server_port,
        ));
        let ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            wrapped,
            runtime,
        )
        .map_err(ZurvanError::Io)?;
        if let Ok(addr) = ep.local_addr() {
            transform_registry().insert(
                addr,
                QuicTransformSpec {
                    salamander_password: options.salamander_password.clone(),
                    hop_ports: Vec::new(),
                    hop_interval: options.hop_interval,
                    logical_server_port: options.logical_server_port,
                    udp_recv_buffer: options.udp_recv_buffer,
                    udp_send_buffer: options.udp_send_buffer,
                },
            );
        }
        ep
    } else {
        Endpoint::new(
            EndpointConfig::default(),
            Some(server_cfg),
            std_udp,
            runtime,
        )
        .map_err(ZurvanError::Io)?
    };
    Ok(endpoint)
}

pub fn bind_quic_client(
    bind_addr: SocketAddr,
    custom_ca_pem: Option<&[u8]>,
    options: &QuicOptions,
) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = custom_ca_pem {
        let mut reader = io::BufReader::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert.map_err(|e| ZurvanError::Protocol(format!("bad CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| ZurvanError::Protocol(format!("add CA cert: {e}")))?;
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| ZurvanError::Protocol(format!("QUIC TLS1.3 client config: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols.clone_from(&options.alpn);
    tls_cfg.enable_early_data = true;

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|err| ZurvanError::Protocol(format!("QuicClientConfig error: {err}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_transport_config(options)?);

    let std_udp = UdpSocketFactory::new(UdpSocketOptions {
        reuse_addr: false,
        recv_buffer_size: Some(options.udp_recv_buffer),
        send_buffer_size: Some(options.udp_send_buffer),
        ..UdpSocketOptions::default()
    })
    .bind_std(bind_addr)?;

    let runtime = quinn::default_runtime()
        .ok_or_else(|| ZurvanError::Other("no async runtime available for quinn".to_owned()))?;
    let mut endpoint = if options
        .salamander_password
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || !options.hop_ports.is_empty()
    {
        let raw_sock = runtime.wrap_udp_socket(std_udp).map_err(ZurvanError::Io)?;
        let wrapped = Arc::new(QuicUdpTransform::new(
            raw_sock,
            options.salamander_password.as_deref(),
            options.hop_ports.clone(),
            options.hop_interval,
            options.logical_server_port,
        ));
        let ep =
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, wrapped, runtime)
                .map_err(ZurvanError::Io)?;
        if let Ok(addr) = ep.local_addr() {
            transform_registry().insert(
                addr,
                QuicTransformSpec {
                    salamander_password: options.salamander_password.clone(),
                    hop_ports: options.hop_ports.clone(),
                    hop_interval: options.hop_interval,
                    logical_server_port: options.logical_server_port,
                    udp_recv_buffer: options.udp_recv_buffer,
                    udp_send_buffer: options.udp_send_buffer,
                },
            );
        }
        ep
    } else {
        Endpoint::new(EndpointConfig::default(), None, std_udp, runtime).map_err(ZurvanError::Io)?
    };
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

pub fn migrate_quic_endpoint(endpoint: &Endpoint, new_bind: SocketAddr) -> Result<()> {
    let old_addr = endpoint.local_addr().ok();
    let spec = old_addr.and_then(|addr| transform_registry().remove(&addr).map(|(_, v)| v));
    let sock_opts = spec
        .as_ref()
        .map_or_else(UdpSocketOptions::default, |s| UdpSocketOptions {
            recv_buffer_size: Some(s.udp_recv_buffer),
            send_buffer_size: Some(s.udp_send_buffer),
            ..UdpSocketOptions::default()
        });
    let std_udp = UdpSocketFactory::new(sock_opts).bind_std(new_bind)?;
    if let Some(spec) = spec {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| ZurvanError::Other("no async runtime available for quinn".to_owned()))?;
        let raw_sock = runtime.wrap_udp_socket(std_udp).map_err(ZurvanError::Io)?;
        let wrapped = Arc::new(QuicUdpTransform::new(
            raw_sock,
            spec.salamander_password.as_deref(),
            spec.hop_ports.clone(),
            spec.hop_interval,
            spec.logical_server_port,
        ));
        endpoint.rebind_abstract(wrapped).map_err(ZurvanError::Io)?;
        if let Ok(new_addr) = endpoint.local_addr() {
            transform_registry().insert(new_addr, spec);
        }
        Ok(())
    } else {
        endpoint.rebind(std_udp).map_err(ZurvanError::Io)
    }
}

#[derive(Debug)]
pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicBiStream {
    pub const fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl ProxyStream for QuicBiStream {}
