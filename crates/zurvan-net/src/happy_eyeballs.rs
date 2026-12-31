use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Host, Result, ZurvanError,
};

use crate::backend::{IoBackend, TokioIoBackend};
use crate::factory::TcpDialer;
use crate::options::{TcpDialerOptions, UdpSocketOptions};

pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainStrategy {
    #[default]
    PreferIpv6,

    PreferIpv4,

    Ipv4Only,

    Ipv6Only,

    AsIs,
}

pub trait DnsResolver: Send + Sync + 'static {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl DnsResolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
                .await
                .map_err(ZurvanError::Io)?
                .map(|sock| sock.ip())
                .collect();
            if addrs.is_empty() {
                return Err(ZurvanError::InvalidAddress(format!(
                    "no IP addresses resolved for '{host}'"
                )));
            }
            Ok(addrs)
        })
    }
}

#[derive(Debug, Clone)]
pub struct HappyEyeballsConfig {
    pub attempt_delay: Duration,

    pub strategy: DomainStrategy,

    pub tcp_options: TcpDialerOptions,

    pub udp_options: UdpSocketOptions,
}

impl Default for HappyEyeballsConfig {
    fn default() -> Self {
        Self {
            attempt_delay: DEFAULT_ATTEMPT_DELAY,
            strategy: DomainStrategy::PreferIpv6,
            tcp_options: TcpDialerOptions::default(),
            udp_options: UdpSocketOptions::default(),
        }
    }
}

pub fn order_addresses(candidates: &[IpAddr], strategy: DomainStrategy) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut dedup_as_is = Vec::new();

    for &ip in candidates {
        match ip {
            IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
            IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
        if !dedup_as_is.contains(&ip) {
            dedup_as_is.push(ip);
        }
    }

    match strategy {
        DomainStrategy::Ipv4Only => v4,
        DomainStrategy::Ipv6Only => v6,
        DomainStrategy::AsIs => dedup_as_is,
        DomainStrategy::PreferIpv6 => interleave(&v6, &v4),
        DomainStrategy::PreferIpv4 => interleave(&v4, &v6),
    }
}

fn interleave(primary: &[IpAddr], secondary: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let max_len = primary.len().max(secondary.len());
    for idx in 0..max_len {
        if let Some(&ip) = primary.get(idx) {
            out.push(ip);
        }
        if let Some(&ip) = secondary.get(idx) {
            out.push(ip);
        }
    }
    out
}

pub async fn race_connect_with<T, F, Fut>(
    targets: Vec<SocketAddr>,
    attempt_delay: Duration,
    connect_fn: F,
) -> Result<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = Result<T>> + Send + 'static,
{
    if targets.is_empty() {
        return Err(ZurvanError::InvalidAddress(
            "no target socket addresses to dial".to_owned(),
        ));
    }

    let mut pending = JoinSet::new();
    let mut next_idx = 0_usize;
    let mut last_err: Option<ZurvanError> = None;

    let first = targets[next_idx];
    next_idx += 1;
    let c = connect_fn.clone();
    pending.spawn(async move { c(first).await });

    loop {
        if next_idx < targets.len() {
            let sleep = tokio::time::sleep(attempt_delay);
            tokio::pin!(sleep);

            tokio::select! {
                biased;
                maybe_joined = pending.join_next() => {
                    match maybe_joined {
                        Some(Ok(Ok(stream))) => {
                            pending.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(err))) => {
                            last_err = Some(err);

                            let addr = targets[next_idx];
                            next_idx += 1;
                            let c = connect_fn.clone();
                            pending.spawn(async move { c(addr).await });
                        }
                        Some(Err(join_err)) => {
                            last_err = Some(ZurvanError::Other(format!("dial task failed: {join_err}")));
                        }
                        None => {
                            let addr = targets[next_idx];
                            next_idx += 1;
                            let c = connect_fn.clone();
                            pending.spawn(async move { c(addr).await });
                        }
                    }
                }
                () = &mut sleep => {
                    let addr = targets[next_idx];
                    next_idx += 1;
                    let c = connect_fn.clone();
                    pending.spawn(async move { c(addr).await });
                }
            }
        } else {
            match pending.join_next().await {
                Some(Ok(Ok(stream))) => {
                    pending.abort_all();
                    return Ok(stream);
                }
                Some(Ok(Err(err))) => {
                    last_err = Some(err);
                }
                Some(Err(join_err)) => {
                    last_err = Some(ZurvanError::Other(format!("dial task failed: {join_err}")));
                }
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        ZurvanError::Other(
                            "all Happy Eyeballs connection attempts failed".to_owned(),
                        )
                    }));
                }
            }
        }
    }
}

pub struct HappyEyeballsDialer {
    config: HappyEyeballsConfig,
    resolver: Arc<dyn DnsResolver>,
    tcp_dialer: Arc<TcpDialer>,
    backend: TokioIoBackend,
}

impl std::fmt::Debug for HappyEyeballsDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HappyEyeballsDialer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl HappyEyeballsDialer {
    pub fn new(config: HappyEyeballsConfig) -> Self {
        Self::with_resolver(config, Arc::new(SystemResolver))
    }

    pub fn with_resolver(config: HappyEyeballsConfig, resolver: Arc<dyn DnsResolver>) -> Self {
        let tcp_dialer = Arc::new(TcpDialer::new(config.tcp_options.clone()));
        Self {
            config,
            resolver,
            tcp_dialer,
            backend: TokioIoBackend::new(),
        }
    }

    pub async fn connect_tcp(&self, addr: &Address) -> Result<TcpStream> {
        let targets: Vec<SocketAddr> = match &addr.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, addr.port)],
            Host::Domain(domain) => {
                let resolved = self.resolver.resolve(domain).await?;
                let ordered = order_addresses(&resolved, self.config.strategy);
                if ordered.is_empty() {
                    return Err(ZurvanError::InvalidAddress(format!(
                        "no addresses matching strategy {:?} for '{domain}'",
                        self.config.strategy
                    )));
                }
                ordered
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, addr.port))
                    .collect()
            }
        };

        if targets.len() == 1 {
            return self.tcp_dialer.connect(targets[0]).await;
        }

        let dialer = Arc::clone(&self.tcp_dialer);
        race_connect_with(targets, self.config.attempt_delay, move |target| {
            let dialer = Arc::clone(&dialer);
            async move { dialer.connect(target).await }
        })
        .await
    }

    pub async fn resolve_first(&self, addr: &Address) -> Result<SocketAddr> {
        match &addr.host {
            Host::Ip(ip) => Ok(SocketAddr::new(*ip, addr.port)),
            Host::Domain(domain) => {
                let resolved = self.resolver.resolve(domain).await?;
                let ordered = order_addresses(&resolved, self.config.strategy);
                let Some(&ip) = ordered.first() else {
                    return Err(ZurvanError::InvalidAddress(format!(
                        "no addresses matching strategy {:?} for '{domain}'",
                        self.config.strategy
                    )));
                };
                Ok(SocketAddr::new(ip, addr.port))
            }
        }
    }
}

impl Dialer for HappyEyeballsDialer {
    fn dial_tcp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let stream = self.connect_tcp(addr).await?;
            if addr.port != 53
                && let Some(dm) = crate::default_dial_mode()
                && !dm.is_empty()
            {
                return Ok(Box::new(crate::DialModeStream::new(stream, &dm)) as BoxedStream);
            }
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let target = self.resolve_first(addr).await?;
            let bind_addr = if target.is_ipv6() {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            };
            self.backend
                .bind_udp(bind_addr, self.config.udp_options.clone())
                .await
        })
    }
}
