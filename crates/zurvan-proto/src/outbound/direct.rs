use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::net::UdpSocket;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Outbound, PacketConn, Result,
    SessionMeta, ZurvanError,
};
use zurvan_net::{
    DnsResolver, HappyEyeballsConfig, HappyEyeballsDialer, UdpSocketFactory, UdpSocketOptions,
};

#[derive(Debug, Clone)]
pub struct DirectOutboundConfig {
    pub tag: String,
    pub happy_eyeballs: HappyEyeballsConfig,
    pub udp_nat_idle_timeout: Duration,
}

impl Default for DirectOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "direct".to_owned(),
            happy_eyeballs: HappyEyeballsConfig::default(),
            udp_nat_idle_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug)]
struct UdpNatEntry {
    socket: Arc<UdpSocket>,
    last_used_epoch_ms: AtomicU64,
}

#[derive(Debug)]
pub struct FullConeUdpTable {
    entries: DashMap<SocketAddr, Arc<UdpNatEntry>>,
    udp_options: UdpSocketOptions,
    idle_timeout: Duration,
    epoch: Instant,
    last_reap_epoch_ms: AtomicU64,
}

impl FullConeUdpTable {
    pub fn new(udp_options: UdpSocketOptions, idle_timeout: Duration) -> Self {
        Self {
            entries: DashMap::new(),
            udp_options,
            idle_timeout,
            epoch: Instant::now(),
            last_reap_epoch_ms: AtomicU64::new(0),
        }
    }

    pub fn get_or_bind(&self, client_src: SocketAddr, ipv6: bool) -> Result<Arc<UdpSocket>> {
        let now_ms = self.now_ms();
        let last_reap = self.last_reap_epoch_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_reap) >= 30_000
            && self
                .last_reap_epoch_ms
                .compare_exchange(last_reap, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let _ = self.reap_idle();
        }
        if let Some(entry) = self.entries.get(&client_src) {
            entry.last_used_epoch_ms.store(now_ms, Ordering::Relaxed);
            return Ok(Arc::clone(&entry.socket));
        }

        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = Arc::new(UdpSocketFactory::new(self.udp_options.clone()).bind_tokio(bind_addr)?);
        let entry = Arc::new(UdpNatEntry {
            socket: Arc::clone(&sock),
            last_used_epoch_ms: AtomicU64::new(now_ms),
        });
        self.entries.insert(client_src, entry);
        Ok(sock)
    }

    pub fn reap_idle(&self) -> usize {
        let now_ms = self.now_ms();
        let timeout_ms = u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let mut removed = 0_usize;
        self.entries.retain(|_, entry| {
            let last = entry.last_used_epoch_ms.load(Ordering::Relaxed);
            let alive = now_ms.saturating_sub(last) < timeout_ms;
            if !alive {
                removed += 1;
            }
            alive
        });
        removed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[derive(Debug)]
pub struct DirectOutbound {
    tag: String,
    dialer: Arc<HappyEyeballsDialer>,
    udp_nat: Arc<FullConeUdpTable>,
}

impl DirectOutbound {
    pub fn new(config: DirectOutboundConfig) -> Self {
        let udp_nat = Arc::new(FullConeUdpTable::new(
            config.happy_eyeballs.udp_options.clone(),
            config.udp_nat_idle_timeout,
        ));
        let dialer = Arc::new(HappyEyeballsDialer::new(config.happy_eyeballs));
        Self {
            tag: config.tag,
            dialer,
            udp_nat,
        }
    }

    pub fn with_resolver(config: DirectOutboundConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        let udp_nat = Arc::new(FullConeUdpTable::new(
            config.happy_eyeballs.udp_options.clone(),
            config.udp_nat_idle_timeout,
        ));
        let dialer = Arc::new(HappyEyeballsDialer::with_resolver(
            config.happy_eyeballs,
            resolver,
        ));
        Self {
            tag: config.tag,
            dialer,
            udp_nat,
        }
    }

    pub fn udp_nat(&self) -> &Arc<FullConeUdpTable> {
        &self.udp_nat
    }
}

impl Outbound for DirectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let target = meta.effective_destination(true);
            let stream = self.dialer.dial_tcp(&target).await?;
            let fm = zurvan_transport::default_tcp_finalmask();
            if target.port != 53 && !fm.is_empty() {
                return Ok(zurvan_transport::wrap_tcp_finalmask(stream, &fm));
            }
            Ok(stream)
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let target = meta.effective_destination(true);
            let resolved = self.dialer.resolve_first(&target).await?;
            let socket = self.udp_nat.get_or_bind(meta.source, resolved.is_ipv6())?;
            Ok(Box::new(DirectPacketConn {
                socket,
                dialer: Arc::clone(&self.dialer),
            }) as BoxedPacketConn)
        })
    }
}

#[derive(Debug)]
struct DirectPacketConn {
    socket: Arc<UdpSocket>,
    dialer: Arc<HappyEyeballsDialer>,
}

impl PacketConn for DirectPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let (n, peer) = self.socket.recv_from(buf).await?;
            Ok((n, Address::from_socket_addr(peer)))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let resolved = self.dialer.resolve_first(target).await?;
            let n = self.socket.send_to(buf, resolved).await?;
            Ok(n)
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(ZurvanError::Io)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
