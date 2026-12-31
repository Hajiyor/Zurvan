use std::net::IpAddr;

use bytes::Bytes;
use ipnet::{Ipv4Net, Ipv6Net};
use tokio::sync::mpsc;
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,

    pub mtu: u16,

    pub inet4_address: Option<Ipv4Net>,

    pub inet6_address: Option<Ipv6Net>,

    pub multi_queue: bool,

    pub gso_offload: bool,

    pub raw_fd: Option<i32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "zurvan0".to_owned(),
            mtu: 1500,
            inet4_address: "172.19.0.1/30".parse().ok(),
            inet6_address: "fdfe:dcba:9876::1/126".parse().ok(),
            multi_queue: true,
            gso_offload: true,
            raw_fd: None,
        }
    }
}

pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;

    fn mtu(&self) -> u16;

    fn recv_packet(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Bytes>> + Send + '_>>;

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>>;
}

#[derive(Debug)]
pub struct ChannelTunDevice {
    name: String,
    mtu: u16,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    tx: mpsc::Sender<Bytes>,
}

#[derive(Debug)]
pub struct ChannelTunPeer {
    pub tx: mpsc::Sender<Bytes>,
    pub rx: mpsc::Receiver<Bytes>,
}

impl ChannelTunDevice {
    pub fn pair(name: impl Into<String>, mtu: u16, capacity: usize) -> (Self, ChannelTunPeer) {
        let (to_stack_tx, to_stack_rx) = mpsc::channel(capacity.max(16));
        let (to_kernel_tx, to_kernel_rx) = mpsc::channel(capacity.max(16));
        (
            Self {
                name: name.into(),
                mtu,
                rx: tokio::sync::Mutex::new(to_stack_rx),
                tx: to_kernel_tx,
            },
            ChannelTunPeer {
                tx: to_stack_tx,
                rx: to_kernel_rx,
            },
        )
    }
}

impl TunDevice for ChannelTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn recv_packet(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Bytes>> + Send + '_>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or(ZurvanError::Closed("TUN device closed"))
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            self.tx
                .send(packet)
                .await
                .map_err(|_| ZurvanError::Closed("TUN peer dropped"))
        })
    }
}

pub fn is_valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn validate_tun_config(cfg: &TunConfig) -> Result<()> {
    if !is_valid_interface_name(&cfg.name) {
        return Err(ZurvanError::Other(format!(
            "invalid TUN interface name '{}': must be 1..=15 ASCII [A-Za-z0-9._-] chars",
            cfg.name
        )));
    }
    if cfg.mtu < 576 {
        return Err(ZurvanError::Other(format!(
            "invalid TUN MTU {}: must be >= 576",
            cfg.mtu
        )));
    }
    if cfg.inet4_address.is_none() && cfg.inet6_address.is_none() {
        return Err(ZurvanError::Other(
            "TUN config must specify at least one IPv4 or IPv6 address".into(),
        ));
    }
    Ok(())
}

pub fn is_tun_local_ip(cfg: &TunConfig, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => cfg.inet4_address.is_some_and(|net| net.contains(&v4)),
        IpAddr::V6(v6) => cfg.inet6_address.is_some_and(|net| net.contains(&v6)),
    }
}

static ATTACHED_TUN_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

pub fn set_attached_tun_fd(fd: Option<i32>) {
    let raw = fd.filter(|&v| v >= 0).unwrap_or(-1);
    ATTACHED_TUN_FD.store(raw, std::sync::atomic::Ordering::Release);
}

pub fn attached_tun_fd() -> Option<i32> {
    let raw = ATTACHED_TUN_FD.load(std::sync::atomic::Ordering::Acquire);
    (raw >= 0).then_some(raw)
}
