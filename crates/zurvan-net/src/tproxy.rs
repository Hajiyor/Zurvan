use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use tokio::net::{TcpStream, UdpSocket};
use tracing::warn;
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone)]
pub struct TproxyConfig {
    pub tproxy_port: u16,

    pub tproxy_fwmark: u32,

    pub bypass_fwmark: u32,

    pub route_table: u32,

    pub enable_tcp: bool,

    pub enable_udp: bool,

    pub bypass_cidrs: Vec<String>,
}

impl Default for TproxyConfig {
    fn default() -> Self {
        Self {
            tproxy_port: 12345,
            tproxy_fwmark: 0x1,
            bypass_fwmark: 0xFF,
            route_table: 100,
            enable_tcp: true,
            enable_udp: true,
            bypass_cidrs: vec![
                "127.0.0.0/8".to_owned(),
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
                "224.0.0.0/4".to_owned(),
                "255.255.255.255/32".to_owned(),
            ],
        }
    }
}

fn parse_validated_cidr(entry: &str) -> Option<(IpAddr, u8)> {
    let trimmed = entry.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/')?;
    let ip = ip_str.parse::<IpAddr>().ok()?;
    let prefix = prefix_str.parse::<u8>().ok()?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((ip, prefix))
}

pub fn generate_nftables_ruleset(cfg: &TproxyConfig) -> String {
    use std::fmt::Write;
    let mut bypass_v4: Vec<String> = Vec::new();
    let mut bypass_v6: Vec<String> = vec![
        "::1/128".to_owned(),
        "fc00::/7".to_owned(),
        "fe80::/10".to_owned(),
        "ff00::/8".to_owned(),
    ];
    for entry in &cfg.bypass_cidrs {
        if let Some((ip, prefix)) = parse_validated_cidr(entry) {
            let formatted = format!("{ip}/{prefix}");
            match ip {
                IpAddr::V4(_) => {
                    if !bypass_v4.contains(&formatted) {
                        bypass_v4.push(formatted);
                    }
                }
                IpAddr::V6(_) => {
                    if !bypass_v6.contains(&formatted) {
                        bypass_v6.push(formatted);
                    }
                }
            }
        } else {
            warn!(cidr = %entry, "ignoring invalid bypass CIDR entry in nftables ruleset");
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "table inet zurvan_tproxy {{");
    let _ = writeln!(out, "  set bypass_v4 {{");
    let _ = writeln!(out, "    type ipv4_addr");
    let _ = writeln!(out, "    flags interval");
    if !bypass_v4.is_empty() {
        let joined = bypass_v4.join(", ");
        let _ = writeln!(out, "    elements = {{ {joined} }}");
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  set bypass_v6 {{");
    let _ = writeln!(out, "    type ipv6_addr");
    let _ = writeln!(out, "    flags interval");
    if !bypass_v6.is_empty() {
        let joined = bypass_v6.join(", ");
        let _ = writeln!(out, "    elements = {{ {joined} }}");
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain prerouting {{");
    let _ = writeln!(
        out,
        "    type filter hook prerouting priority mangle; policy accept;"
    );
    let _ = writeln!(out, "    meta mark {:#x} return", cfg.bypass_fwmark);
    if cfg.enable_udp {
        let _ = writeln!(
            out,
            "    ip daddr != 127.0.0.0/8 udp dport 53 tproxy ip to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    ip6 daddr != ::1/128 udp dport 53 tproxy ip6 to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
    }
    let _ = writeln!(out, "    ip daddr @bypass_v4 return");
    let _ = writeln!(out, "    ip6 daddr @bypass_v6 return");
    if cfg.enable_tcp {
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta l4proto tcp tproxy ip to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta l4proto tcp tproxy ip6 to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
    }
    if cfg.enable_udp {
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta l4proto udp tproxy ip to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta l4proto udp tproxy ip6 to :{} meta mark set {:#x} accept",
            cfg.tproxy_port, cfg.tproxy_fwmark
        );
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain output {{");
    let _ = writeln!(
        out,
        "    type route hook output priority mangle; policy accept;"
    );
    let _ = writeln!(out, "    meta mark {:#x} return", cfg.bypass_fwmark);
    if cfg.enable_udp {
        let _ = writeln!(
            out,
            "    ip daddr != 127.0.0.0/8 udp dport 53 meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    ip6 daddr != ::1/128 udp dport 53 meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
    }
    let _ = writeln!(out, "    ip daddr @bypass_v4 return");
    let _ = writeln!(out, "    ip6 daddr @bypass_v6 return");
    if cfg.enable_tcp {
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta l4proto tcp meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta l4proto tcp meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
    }
    if cfg.enable_udp {
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta l4proto udp meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta l4proto udp meta mark set {:#x} accept",
            cfg.tproxy_fwmark
        );
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain output_v6_guard {{");
    let _ = writeln!(
        out,
        "    type filter hook output priority filter; policy accept;"
    );
    let _ = writeln!(out, "    meta mark {:#x} return", cfg.bypass_fwmark);
    let _ = writeln!(out, "    ip6 daddr @bypass_v6 return");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

pub fn generate_tproxy_ip_rules(cfg: &TproxyConfig) -> (Vec<String>, Vec<String>) {
    let apply = vec![
        format!(
            "ip rule add fwmark {:#x} table {}",
            cfg.tproxy_fwmark, cfg.route_table
        ),
        format!(
            "ip route add local 0.0.0.0/0 dev lo table {}",
            cfg.route_table
        ),
        format!(
            "ip -6 rule add fwmark {:#x} table {}",
            cfg.tproxy_fwmark, cfg.route_table
        ),
        format!(
            "ip -6 route add local ::/0 dev lo table {}",
            cfg.route_table
        ),
    ];
    let teardown = vec![
        "nft delete table inet zurvan_tproxy".to_owned(),
        format!(
            "ip -6 route del local ::/0 dev lo table {}",
            cfg.route_table
        ),
        format!(
            "ip -6 rule del fwmark {:#x} table {}",
            cfg.tproxy_fwmark, cfg.route_table
        ),
        format!(
            "ip route del local 0.0.0.0/0 dev lo table {}",
            cfg.route_table
        ),
        format!(
            "ip rule del fwmark {:#x} table {}",
            cfg.tproxy_fwmark, cfg.route_table
        ),
    ];
    (apply, teardown)
}

pub type TproxyRollbackExecutor = Arc<dyn Fn(&str) + Send + Sync>;

pub struct TproxyGuard {
    teardown_cmds: Mutex<Vec<String>>,
    rollback_exec: TproxyRollbackExecutor,
}

impl std::fmt::Debug for TproxyGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.teardown_cmds.lock().map_or(0, |v| v.len());
        f.debug_struct("TproxyGuard")
            .field("pending_teardown_cmds", &count)
            .finish_non_exhaustive()
    }
}

impl TproxyGuard {
    #[cfg(target_os = "linux")]
    pub fn apply_system(cfg: &TproxyConfig) -> Result<Self> {
        let nft_ruleset = generate_nftables_ruleset(cfg);
        let (apply_ip, teardown_ip) = generate_tproxy_ip_rules(cfg);
        let rollback_exec: TproxyRollbackExecutor = Arc::new(|cmd: &str| {
            let _ = run_shell_free_cmd(cmd);
        });
        let mut v4_script = String::new();
        let mut v6_script = String::new();
        for cmd in &apply_ip {
            if let Some(rest) = cmd.strip_prefix("ip -6 ") {
                v6_script.push_str(rest);
                v6_script.push('\n');
            } else if let Some(rest) = cmd.strip_prefix("ip ") {
                v4_script.push_str(rest);
                v4_script.push('\n');
            }
        }
        run_nft_stdin(&nft_ruleset)?;
        let res = run_ip_batch_stdin(&["-batch", "-"], &v4_script)
            .and_then(|()| run_ip_batch_stdin(&["-6", "-batch", "-"], &v6_script));
        if let Err(err) = res {
            for td in &teardown_ip {
                let _ = run_shell_free_cmd(td);
            }
            return Err(err);
        }
        Ok(Self {
            teardown_cmds: Mutex::new(teardown_ip),
            rollback_exec,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn apply_system(_cfg: &TproxyConfig) -> Result<Self> {
        Err(ZurvanError::Protocol(
            "TPROXY system setup is only supported on Linux".into(),
        ))
    }

    pub fn apply_with<FNft, FIp>(
        nft_ruleset: &str,
        apply_ip_cmds: &[String],
        teardown_cmds: Vec<String>,
        mut apply_nft: FNft,
        mut apply_ip: FIp,
        rollback_exec: TproxyRollbackExecutor,
    ) -> Result<Self>
    where
        FNft: FnMut(&str) -> Result<()>,
        FIp: FnMut(&str) -> Result<()>,
    {
        apply_nft(nft_ruleset)?;
        for cmd in apply_ip_cmds {
            if let Err(err) = apply_ip(cmd) {
                for td in &teardown_cmds {
                    (rollback_exec)(td);
                }
                return Err(err);
            }
        }
        Ok(Self {
            teardown_cmds: Mutex::new(teardown_cmds),
            rollback_exec,
        })
    }

    pub fn teardown_now(&self) {
        if let Ok(mut cmds) = self.teardown_cmds.lock() {
            for cmd in cmds.drain(..) {
                (self.rollback_exec)(&cmd);
            }
        }
    }
}

impl Drop for TproxyGuard {
    fn drop(&mut self) {
        self.teardown_now();
    }
}

#[cfg(target_os = "linux")]
fn run_nft_stdin(ruleset: &str) -> Result<()> {
    use std::io::Write;
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(ZurvanError::Io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(ZurvanError::Io)?;
    }
    let output = child.wait_with_output().map_err(ZurvanError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ZurvanError::Other(format!(
            "nftables apply failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ip_batch_stdin(args: &[&str], script: &str) -> Result<()> {
    use std::io::Write;
    if script.is_empty() {
        return Ok(());
    }
    let mut child = Command::new("ip")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(ZurvanError::Io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(ZurvanError::Io)?;
    }
    let output = child.wait_with_output().map_err(ZurvanError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ZurvanError::Other(format!(
            "TPROXY ip {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_shell_free_cmd(cmd: &str) -> Result<()> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let Some((prog, args)) = parts.split_first() else {
        return Ok(());
    };
    let output = Command::new(prog)
        .args(args)
        .output()
        .map_err(ZurvanError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ZurvanError::Other(format!(
            "TPROXY command `{cmd}` failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    use std::os::fd::AsRawFd;

    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    let fd = stream.as_raw_fd();
    let local = stream.local_addr().map_err(ZurvanError::Io)?;
    match local {
        SocketAddr::V4(_) => {
            let mut storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_IP,
                    SO_ORIGINAL_DST,
                    (&raw mut storage).cast::<libc::c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(ZurvanError::Io(std::io::Error::last_os_error()));
            }
            let ip = Ipv4Addr::from(u32::from_be(storage.sin_addr.s_addr));
            let port = u16::from_be(storage.sin_port);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        SocketAddr::V6(_) => {
            let mut storage: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;

            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_IPV6,
                    IP6T_SO_ORIGINAL_DST,
                    (&raw mut storage).cast::<libc::c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(ZurvanError::Io(std::io::Error::last_os_error()));
            }
            let ip = Ipv6Addr::from(storage.sin6_addr.s6_addr);
            let port = u16::from_be(storage.sin6_port);
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn get_original_dst(_stream: &TcpStream) -> Result<SocketAddr> {
    Err(ZurvanError::Protocol(
        "REDIRECT SO_ORIGINAL_DST is only supported on Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn enable_udp_recv_origdstaddr(socket: &UdpSocket) -> Result<()> {
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    let local = socket.local_addr().map_err(ZurvanError::Io)?;
    let enable: libc::c_int = 1;
    let (level, opt) = match local {
        SocketAddr::V4(_) => (libc::SOL_IP, libc::IP_RECVORIGDSTADDR),
        SocketAddr::V6(_) => (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR),
    };

    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const enable).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(ZurvanError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enable_udp_recv_origdstaddr(_socket: &UdpSocket) -> Result<()> {
    Err(ZurvanError::Protocol(
        "TPROXY IP_RECVORIGDSTADDR is only supported on Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub async fn recv_tproxy_udp(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> Result<(usize, SocketAddr, SocketAddr)> {
    use std::os::fd::AsRawFd;

    let local_fallback = socket.local_addr().map_err(ZurvanError::Io)?;
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            let fd = socket.as_raw_fd();
            let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: buf.len(),
            };
            let mut cmsg_buf = [0_u8; 128];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&raw mut src_storage).cast::<libc::c_void>();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            #[allow(clippy::useless_conversion)]
            {
                msg.msg_controllen = cmsg_buf.len().try_into().unwrap_or(0);
            }

            let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }

            let src_addr = sockaddr_storage_to_std(&src_storage, msg.msg_namelen as usize)
                .ok_or_else(|| std::io::Error::other("unsupported source sockaddr family"))?;

            let mut orig_dst = local_fallback;

            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            while !cmsg.is_null() {
                let hdr = unsafe { &*cmsg };
                if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                    let min_len = unsafe {
                        libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as u32) as usize
                    };
                    if hdr.cmsg_len >= min_len {
                        let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<libc::sockaddr_in>();
                        let sin = unsafe { std::ptr::read_unaligned(data) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        let port = u16::from_be(sin.sin_port);
                        orig_dst = SocketAddr::new(IpAddr::V4(ip), port);
                        break;
                    }
                }
                if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                    let min_len = unsafe {
                        libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in6>() as u32) as usize
                    };
                    if hdr.cmsg_len >= min_len {
                        let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<libc::sockaddr_in6>();
                        let sin6 = unsafe { std::ptr::read_unaligned(data) };
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        let port = u16::from_be(sin6.sin6_port);
                        orig_dst = SocketAddr::new(IpAddr::V6(ip), port);
                        break;
                    }
                }
                cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
            }

            Ok((n as usize, src_addr, orig_dst))
        })
        .await
        .map_err(ZurvanError::Io)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn sockaddr_storage_to_std(storage: &libc::sockaddr_storage, namelen: usize) -> Option<SocketAddr> {
    if namelen < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            if namelen < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            let sin = unsafe {
                std::ptr::read_unaligned(std::ptr::from_ref(storage).cast::<libc::sockaddr_in>())
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 => {
            if namelen < std::mem::size_of::<libc::sockaddr_in6>() {
                return None;
            }
            let sin6 = unsafe {
                std::ptr::read_unaligned(std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>())
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn recv_tproxy_udp(
    _socket: &UdpSocket,
    _buf: &mut [u8],
) -> Result<(usize, SocketAddr, SocketAddr)> {
    Err(ZurvanError::Protocol(
        "TPROXY IP_RECVORIGDSTADDR is only supported on Linux".into(),
    ))
}
