use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zurvan_common::{Result, ZurvanError};

#[cfg(not(windows))]
use crate::options::KeepaliveOptions;
use crate::options::{TcpDialerOptions, TcpListenerOptions, UdpSocketOptions};
use crate::platform;

#[derive(Debug, Clone)]
pub struct TcpListenerFactory {
    options: TcpListenerOptions,
}

impl Default for TcpListenerFactory {
    fn default() -> Self {
        Self::new(TcpListenerOptions::default())
    }
}

impl TcpListenerFactory {
    pub const fn new(options: TcpListenerOptions) -> Self {
        Self { options }
    }

    pub const fn options(&self) -> &TcpListenerOptions {
        &self.options
    }

    pub fn bind_std(&self, addr: SocketAddr) -> io::Result<std::net::TcpListener> {
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;

        if self.options.reuse_addr {
            socket.set_reuse_address(true)?;
        }
        if self.options.reuse_port {
            platform::set_reuse_port(&socket, true)?;
        }
        if domain == Domain::IPV6
            && let Some(only_v6) = self.options.only_v6
        {
            socket.set_only_v6(only_v6)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        if self.options.nodelay {
            socket.set_tcp_nodelay(true)?;
        }
        #[cfg(not(windows))]
        if let Some(ka) = self.options.keepalive {
            apply_keepalive(&socket, ka)?;
        }
        if let Some(mark) = self.options.fwmark {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        }
        if self.options.transparent {
            platform::set_transparent(&socket, domain, true)?;
        }
        if let Some(qlen) = self.options.fast_open_qlen {
            platform::set_tcp_fastopen_server(&socket, qlen)?;
        }

        socket.bind(&SockAddr::from(addr))?;
        socket.listen(self.options.backlog)?;

        Ok(socket.into())
    }

    pub fn bind_tokio(&self, addr: SocketAddr) -> Result<TcpListener> {
        let std_listener = self.bind_std(addr)?;
        TcpListener::from_std(std_listener).map_err(ZurvanError::Io)
    }
}

#[derive(Debug, Clone)]
pub struct TcpDialer {
    options: TcpDialerOptions,
}

impl Default for TcpDialer {
    fn default() -> Self {
        Self::new(TcpDialerOptions::default())
    }
}

impl TcpDialer {
    pub const fn new(options: TcpDialerOptions) -> Self {
        Self { options }
    }

    pub const fn options(&self) -> &TcpDialerOptions {
        &self.options
    }

    pub fn prepare_tokio_socket(&self, target: SocketAddr) -> io::Result<tokio::net::TcpSocket> {
        let domain = Domain::for_address(target);
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;

        if self.options.nodelay {
            socket.set_tcp_nodelay(true)?;
        }
        if self.options.fast_open {
            platform::set_tcp_fastopen_connect(&socket, true)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        #[cfg(not(windows))]
        if let Some(ka) = self.options.keepalive {
            apply_keepalive(&socket, ka)?;
        }
        if let Some(mark) = self.options.fwmark.or_else(|| {
            (!target.ip().is_loopback())
                .then(default_outbound_fwmark)
                .flatten()
        }) {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        } else if !target.ip().is_loopback()
            && let Some(if_idx) = default_outbound_if_index()
        {
            platform::bind_interface_index(&socket, domain, if_idx)?;
        }
        if let Some(algo) = &self.options.congestion_control {
            platform::set_tcp_congestion(&socket, algo)?;
        }
        #[cfg(unix)]
        if !target.ip().is_loopback() {
            use std::os::unix::io::AsRawFd;
            protect_raw_fd(socket.as_raw_fd())?;
        }

        if let Some(bind_addr) = self.options.bind_addr {
            if self.options.bind_address_no_port && bind_addr.port() == 0 && domain == Domain::IPV4
            {
                let _ = platform::set_bind_address_no_port(&socket, true);
            }
            socket.bind(&SockAddr::from(bind_addr))?;
        } else {
            #[cfg(windows)]
            {
                let any_addr = if domain == Domain::IPV6 {
                    SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
                };
                socket.bind(&SockAddr::from(any_addr))?;
            }
        }

        let std_stream: std::net::TcpStream = socket.into();

        Ok(tokio_tcp_socket_from_std(std_stream))
    }

    pub async fn connect(&self, target: SocketAddr) -> Result<TcpStream> {
        let tokio_sock = self.prepare_tokio_socket(target)?;
        let connect_fut = tokio_sock.connect(target);

        let stream = if let Some(timeout) = self.options.connect_timeout {
            match tokio::time::timeout(timeout, connect_fut).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(ZurvanError::Timeout {
                        operation: "tcp connect",
                        duration: timeout,
                    });
                }
            }
        } else {
            connect_fut.await?
        };

        #[cfg(not(target_os = "linux"))]
        if self.options.nodelay {
            stream.set_nodelay(true)?;
        }

        #[cfg(windows)]
        if let Some(ka) = self.options.keepalive {
            let sock_ref = socket2::SockRef::from(&stream);
            let mut cfg = TcpKeepalive::new().with_time(ka.time);
            if let Some(interval) = ka.interval {
                cfg = cfg.with_interval(interval);
            }
            let _ = sock_ref.set_tcp_keepalive(&cfg);
        }

        Ok(stream)
    }
}

#[derive(Debug, Clone)]
pub struct UdpSocketFactory {
    options: UdpSocketOptions,
}

impl Default for UdpSocketFactory {
    fn default() -> Self {
        Self::new(UdpSocketOptions::default())
    }
}

impl UdpSocketFactory {
    pub const fn new(options: UdpSocketOptions) -> Self {
        Self { options }
    }

    pub const fn options(&self) -> &UdpSocketOptions {
        &self.options
    }

    pub fn bind_std(&self, addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;

        if self.options.reuse_addr {
            socket.set_reuse_address(true)?;
        }
        if self.options.reuse_port {
            platform::set_reuse_port(&socket, true)?;
        }
        if domain == Domain::IPV6
            && let Some(only_v6) = self.options.only_v6
        {
            socket.set_only_v6(only_v6)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        if let Some(mark) = self.options.fwmark.or_else(|| {
            (!addr.ip().is_loopback())
                .then(default_outbound_fwmark)
                .flatten()
        }) {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        } else if !addr.ip().is_loopback()
            && let Some(if_idx) = default_outbound_if_index()
        {
            platform::bind_interface_index(&socket, domain, if_idx)?;
        }
        if self.options.transparent {
            platform::set_transparent(&socket, domain, true)?;
        }
        #[cfg(unix)]
        if !addr.ip().is_loopback() {
            use std::os::unix::io::AsRawFd;
            protect_raw_fd(socket.as_raw_fd())?;
        }

        socket.bind(&SockAddr::from(addr))?;
        Ok(socket.into())
    }

    pub fn bind_tokio(&self, addr: SocketAddr) -> Result<UdpSocket> {
        let std_sock = self.bind_std(addr)?;
        UdpSocket::from_std(std_sock).map_err(ZurvanError::Io)
    }
}

#[cfg(not(windows))]
fn apply_keepalive(socket: &Socket, ka: KeepaliveOptions) -> io::Result<()> {
    let mut cfg = TcpKeepalive::new().with_time(ka.time);
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "windows"
    ))]
    if let Some(interval) = ka.interval {
        cfg = cfg.with_interval(interval);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    if let Some(retries) = ka.retries {
        cfg = cfg.with_retries(retries);
    }
    socket.set_tcp_keepalive(&cfg)
}

#[cfg(unix)]
fn tokio_tcp_socket_from_std(stream: std::net::TcpStream) -> tokio::net::TcpSocket {
    use std::os::unix::io::{FromRawFd, IntoRawFd};
    let raw_fd = stream.into_raw_fd();

    #[allow(unsafe_code)]
    unsafe {
        tokio::net::TcpSocket::from_raw_fd(raw_fd)
    }
}

#[cfg(windows)]
fn tokio_tcp_socket_from_std(stream: std::net::TcpStream) -> tokio::net::TcpSocket {
    use std::os::windows::io::{FromRawSocket, IntoRawSocket};
    let raw = stream.into_raw_socket();

    #[allow(unsafe_code)]
    unsafe {
        tokio::net::TcpSocket::from_raw_socket(raw)
    }
}

static DEFAULT_OUTBOUND_FWMARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static DEFAULT_OUTBOUND_IF_INDEX: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

type DnsCacheMap = std::collections::HashMap<(String, u16), (Vec<SocketAddr>, std::time::Instant)>;
static DNS_CACHE: std::sync::OnceLock<std::sync::Mutex<DnsCacheMap>> = std::sync::OnceLock::new();
static DNS_INFLIGHT: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashSet<(String, u16)>>,
> = std::sync::OnceLock::new();
const DNS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);
const DNS_CACHE_MAX_ENTRIES: usize = 4096;

fn insert_dns_cache(
    guard: &mut DnsCacheMap,
    key: (String, u16),
    addrs: Vec<SocketAddr>,
    now: std::time::Instant,
) {
    if guard.len() >= DNS_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
        guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < DNS_CACHE_TTL);
        if guard.len() >= DNS_CACHE_MAX_ENTRIES
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(key, (addrs, now));
}

pub fn set_default_outbound_fwmark(mark: Option<u32>) {
    DEFAULT_OUTBOUND_FWMARK.store(mark.unwrap_or(0), std::sync::atomic::Ordering::Release);
}

pub fn default_outbound_fwmark() -> Option<u32> {
    match DEFAULT_OUTBOUND_FWMARK.load(std::sync::atomic::Ordering::Acquire) {
        0 => None,
        m => Some(m),
    }
}

pub fn set_default_outbound_if_index(if_index: Option<u32>) {
    DEFAULT_OUTBOUND_IF_INDEX.store(if_index.unwrap_or(0), std::sync::atomic::Ordering::Release);
}

pub fn default_outbound_if_index() -> Option<u32> {
    match DEFAULT_OUTBOUND_IF_INDEX.load(std::sync::atomic::Ordering::Acquire) {
        0 => None,
        idx => Some(idx),
    }
}

pub type SocketProtector = std::sync::Arc<dyn Fn(i32) -> io::Result<()> + Send + Sync>;

static SOCKET_PROTECTOR: std::sync::OnceLock<std::sync::RwLock<Option<SocketProtector>>> =
    std::sync::OnceLock::new();

pub fn set_socket_protector(protector: Option<SocketProtector>) {
    let lock = SOCKET_PROTECTOR.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = protector;
    }
}

pub fn set_protect_socket_path(path: Option<std::path::PathBuf>) {
    match path {
        Some(sock_path) => {
            let protector: SocketProtector = std::sync::Arc::new(move |fd: i32| {
                platform::protect_fd_via_unix_socket(&sock_path, fd)
            });
            set_socket_protector(Some(protector));
        }
        None => set_socket_protector(None),
    }
}

pub fn protect_raw_fd(fd: i32) -> io::Result<()> {
    let Some(lock) = SOCKET_PROTECTOR.get() else {
        return Ok(());
    };
    let protector = lock.read().ok().and_then(|g| g.clone());
    if let Some(cb) = protector {
        cb(fd)?;
    }
    Ok(())
}

pub async fn resolve_host_cached(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let cache = DNS_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = (host.to_owned(), port);
    let mut stale_addrs: Option<Vec<SocketAddr>> = None;
    if let Ok(guard) = cache.lock()
        && let Some((addrs, ts)) = guard.get(&key)
        && !addrs.is_empty()
    {
        if ts.elapsed() < DNS_CACHE_TTL {
            return Ok(addrs.clone());
        }
        stale_addrs = Some(addrs.clone());
    }

    if let Some(cached) = stale_addrs {
        let inflight =
            DNS_INFLIGHT.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
        let should_spawn = inflight.lock().is_ok_and(|mut set| set.insert(key.clone()));
        if should_spawn {
            let bg_host = key.0.clone();
            let bg_key = key;
            let bg_timeout = timeout.min(std::time::Duration::from_secs(5));
            tokio::spawn(async move {
                if let Ok(Ok(resolved)) = tokio::time::timeout(
                    bg_timeout,
                    tokio::net::lookup_host((bg_host.as_str(), port)),
                )
                .await
                {
                    let mut addrs: Vec<SocketAddr> = resolved.collect();
                    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
                    if !addrs.is_empty()
                        && let Some(c) = DNS_CACHE.get()
                        && let Ok(mut guard) = c.lock()
                    {
                        insert_dns_cache(
                            &mut guard,
                            bg_key.clone(),
                            addrs,
                            std::time::Instant::now(),
                        );
                    }
                }
                if let Some(inf) = DNS_INFLIGHT.get()
                    && let Ok(mut set) = inf.lock()
                {
                    set.remove(&bg_key);
                }
            });
        }
        return Ok(cached);
    }

    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "outbound dns lookup",
            duration: timeout,
        })?
        .map_err(ZurvanError::Io)?;

    let mut addrs: Vec<SocketAddr> = resolved.collect();

    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
    if addrs.is_empty() {
        return Err(ZurvanError::Other(format!(
            "DNS returned no addresses for '{host}:{port}'"
        )));
    }
    if let Ok(mut guard) = cache.lock() {
        insert_dns_cache(&mut guard, key, addrs.clone(), std::time::Instant::now());
    }
    Ok(addrs)
}

pub async fn connect_tcp_host(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<TcpStream> {
    let fwmark = default_outbound_fwmark();
    let dialer = std::sync::Arc::new(TcpDialer::new(TcpDialerOptions {
        nodelay: true,
        fwmark,
        connect_timeout: Some(timeout),
        ..TcpDialerOptions::default()
    }));

    let addrs = resolve_host_cached(host, port, timeout).await?;
    let ips: Vec<std::net::IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    let ordered: Vec<SocketAddr> = crate::happy_eyeballs::order_addresses(
        &ips,
        crate::happy_eyeballs::DomainStrategy::PreferIpv4,
    )
    .into_iter()
    .map(|ip| SocketAddr::new(ip, port))
    .collect();
    if ordered.len() == 1 {
        return dialer.connect(ordered[0]).await;
    }
    crate::happy_eyeballs::race_connect_with(
        ordered,
        crate::happy_eyeballs::DEFAULT_ATTEMPT_DELAY,
        move |addr| {
            let dialer = std::sync::Arc::clone(&dialer);
            async move { dialer.connect(addr).await }
        },
    )
    .await
}
