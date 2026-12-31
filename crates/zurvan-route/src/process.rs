use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};

use zurvan_common::Network;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

pub type ProcessLookupHook = Arc<dyn Fn(SocketAddr, Network) -> Option<ProcessInfo> + Send + Sync>;

static PROCESS_LOOKUP_HOOK: OnceLock<RwLock<Option<ProcessLookupHook>>> = OnceLock::new();

pub fn set_process_lookup_hook(hook: Option<ProcessLookupHook>) {
    let lock = PROCESS_LOOKUP_HOOK.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = hook;
    }
}

pub fn lookup_process_by_socket(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    if let Some(lock) = PROCESS_LOOKUP_HOOK.get()
        && let Ok(guard) = lock.read()
        && let Some(hook) = guard.as_ref()
        && let Some(info) = hook(local_addr, network)
    {
        return Some(info);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_lookup(local_addr, network)
    }
    #[cfg(target_os = "macos")]
    {
        macos_lookup(local_addr, network)
    }
    #[cfg(target_os = "windows")]
    {
        windows_lookup(local_addr, network)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let _ = (local_addr, network);
        None
    }
}

#[cfg(any(target_os = "windows", target_os = "macos", test))]
fn extract_exe_basename(exe_path: &str) -> String {
    exe_path
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(exe_path)
        .to_owned()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_proc_ip(ip_hex: &str) -> Option<std::net::IpAddr> {
    match ip_hex.len() {
        8 => {
            let word = u32::from_str_radix(ip_hex, 16).ok()?;
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                word.to_ne_bytes(),
            )))
        }
        32 => {
            let mut octets = [0_u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
                octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn linux_lookup(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    let table_path = match (network, local_addr.is_ipv6()) {
        (Network::Tcp, false) => "/proc/net/tcp",
        (Network::Tcp, true) => "/proc/net/tcp6",
        (Network::Udp, false) => "/proc/net/udp",
        (Network::Udp, true) => "/proc/net/udp6",
    };

    let target_ip = local_addr.ip();
    let target_port_hex = format!("{:04X}", local_addr.port());
    let content = std::fs::read_to_string(table_path).ok()?;
    let mut exact_match: Option<(u64, u32)> = None;
    let mut wildcard_match: Option<(u64, u32)> = None;

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        if !port_hex.eq_ignore_ascii_case(&target_port_hex) {
            continue;
        }
        let Some(row_ip) = parse_proc_ip(ip_hex) else {
            continue;
        };
        let Ok(uid) = cols[7].parse::<u32>() else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let ip_matches = match (target_ip, row_ip) {
            (std::net::IpAddr::V4(t), std::net::IpAddr::V4(r)) => t == r,
            (std::net::IpAddr::V6(t), std::net::IpAddr::V6(r)) => t == r,
            (std::net::IpAddr::V4(t), std::net::IpAddr::V6(r)) => r.to_ipv4_mapped() == Some(t),
            _ => false,
        };
        if ip_matches {
            exact_match = Some((inode, uid));
            break;
        }
        if row_ip.is_unspecified() && wildcard_match.is_none() {
            wildcard_match = Some((inode, uid));
        }
    }

    let (inode, uid) = exact_match.or(wildcard_match)?;
    let expected_link = format!("socket:[{inode}]");

    let proc_entries = std::fs::read_dir("/proc").ok()?;
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.to_str() == Some(expected_link.as_str())
            {
                let comm = std::fs::read_to_string(entry.path().join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let exe_path = std::fs::read_link(entry.path().join("exe"))
                    .ok()
                    .and_then(|p| p.to_str().map(str::to_owned));
                return Some(ProcessInfo {
                    pid,
                    uid,
                    name: comm,
                    exe_path,
                });
            }
        }
    }

    Some(ProcessInfo {
        pid: 0,
        uid,
        name: String::new(),
        exe_path: None,
    })
}

#[cfg(target_os = "windows")]
fn windows_lookup(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    let pid = match (network, local_addr) {
        (Network::Tcp, SocketAddr::V4(v4)) => lookup_tcp_v4_pid(*v4.ip(), v4.port())?,
        (Network::Tcp, SocketAddr::V6(v6)) => lookup_tcp_v6_pid(*v6.ip(), v6.port())?,
        (Network::Udp, SocketAddr::V4(v4)) => lookup_udp_v4_pid(*v4.ip(), v4.port())?,
        (Network::Udp, SocketAddr::V6(v6)) => lookup_udp_v6_pid(*v6.ip(), v6.port())?,
    };
    let exe_path = query_process_image_path(pid);
    let name = exe_path
        .as_deref()
        .map_or_else(|| format!("pid-{pid}"), extract_exe_basename);
    Some(ProcessInfo {
        pid,
        uid: 0,
        name,
        exe_path,
    })
}

#[cfg(target_os = "windows")]
fn port_from_win_dword(raw_port: u32) -> u16 {
    u16::from_be((raw_port & 0xFFFF) as u16)
}

#[cfg(target_os = "windows")]
fn fetch_iphlp_table<F>(mut call: F) -> Option<Vec<u8>>
where
    F: FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

    let mut size: u32 = 0;
    let rc = call(std::ptr::null_mut(), &raw mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
        return None;
    }
    if size == 0 {
        return None;
    }

    for _ in 0..3 {
        let mut buf = vec![0_u8; size as usize];
        let rc = call(buf.as_mut_ptr().cast::<core::ffi::c_void>(), &raw mut size);
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn lookup_tcp_v4_pid(local_ip: std::net::Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let buf = fetch_iphlp_table(|ptr, size| {
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }

        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_TCPROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.dwLocalAddr == target_ip {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_tcp_v6_pid(local_ip: std::net::Ipv6Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let buf = fetch_iphlp_table(|ptr, size| {
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let target_octets = local_ip.octets();
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }

        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_TCP6ROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.ucLocalAddr == target_octets {
                return Some(row.dwOwningPid);
            }
            if row.ucLocalAddr == [0_u8; 16] {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_udp_v4_pid(local_ip: std::net::Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let buf = fetch_iphlp_table(|ptr, size| {
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedUdpTable(ptr, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }

        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_UDPROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.dwLocalAddr == target_ip {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_udp_v6_pid(local_ip: std::net::Ipv6Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let buf = fetch_iphlp_table(|ptr, size| {
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedUdpTable(ptr, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let target_octets = local_ip.octets();
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }

        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_UDP6ROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.ucLocalAddr == target_octets {
                return Some(row.dwOwningPid);
            }
            if row.ucLocalAddr == [0_u8; 16] {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn query_process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    if pid == 0 {
        return None;
    }

    #[allow(unsafe_code)]
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf = [0_u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);

    #[allow(unsafe_code)]
    let ok = unsafe {
        let res = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len);
        let _ = CloseHandle(handle);
        res
    };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(target_os = "macos")]
fn macos_lookup(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    use std::ffi::c_void;
    use std::net::IpAddr;

    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_IN: libc::c_int = 1;
    const SOCKINFO_TCP: libc::c_int = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(clippy::struct_field_names)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: i64,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(clippy::struct_field_names)]
    struct InSockInfoPrefix {
        insi_fport: i32,
        insi_lport: i32,
        insi_gencnt: u64,
        insi_flags: u32,
        insi_flow: u32,
        insi_vflag: u8,
        insi_ip_ttl: u8,
        rfu_1: u32,
        insi_faddr: [u8; 16],
        insi_laddr: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketInfo {
        soi_stat: [u8; 136],
        soi_so: u64,
        soi_pcb: u64,
        soi_type: i32,
        soi_protocol: i32,
        soi_family: i32,
        soi_options: i16,
        soi_linger: i16,
        soi_state: i16,
        soi_qlen: i16,
        soi_incqlen: i16,
        soi_qlimit: i16,
        soi_timeo: i16,
        soi_error: u16,
        soi_oobmark: u32,
        soi_rcv: [u32; 6],
        soi_snd: [u32; 6],
        soi_kind: i32,
        rfu_1: u32,

        insi: InSockInfoPrefix,
        _proto_tail: [u8; 528 - std::mem::size_of::<InSockInfoPrefix>()],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketFdInfo {
        pfi: ProcFileInfo,
        psi: SocketInfo,
    }

    #[allow(unsafe_code)]
    let pid_bytes = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if pid_bytes <= 0 {
        return None;
    }
    let pid_cap = (pid_bytes as usize / std::mem::size_of::<libc::pid_t>()) + 64;
    let mut pids = vec![0_i32; pid_cap];
    let pid_buf_bytes = i32::try_from(pids.len() * std::mem::size_of::<libc::pid_t>()).ok()?;

    #[allow(unsafe_code)]
    let pid_count =
        unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), pid_buf_bytes) };
    if pid_count <= 0 {
        return None;
    }
    let pid_count = (pid_count as usize).min(pids.len());

    let want_port = local_addr.port();
    let want_proto = match network {
        Network::Tcp => libc::IPPROTO_TCP,
        Network::Udp => libc::IPPROTO_UDP,
    };

    let fd_info_size = std::mem::size_of::<libc::proc_fdinfo>();
    let sock_fd_info_size = i32::try_from(std::mem::size_of::<SocketFdInfo>()).ok()?;
    let mut fallback_match: Option<(u32, u32)> = None;

    for &pid in &pids[..pid_count] {
        if pid <= 0 {
            continue;
        }

        #[allow(unsafe_code)]
        let fds_bytes =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if fds_bytes <= 0 {
            continue;
        }
        let fd_cap = (fds_bytes as usize / fd_info_size) + 8;
        let mut fds = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            fd_cap
        ];
        let fds_buf_bytes = i32::try_from(fds.len() * fd_info_size).unwrap_or(i32::MAX);

        #[allow(unsafe_code)]
        let filled = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                fds_buf_bytes,
            )
        };
        if filled <= 0 {
            continue;
        }
        let fd_count = (filled as usize / fd_info_size).min(fds.len());

        for fd_entry in &fds[..fd_count] {
            if fd_entry.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }

            #[allow(unsafe_code)]
            let (rc, sinfo) = unsafe {
                let mut info: SocketFdInfo = std::mem::zeroed();
                let res = libc::proc_pidfdinfo(
                    pid,
                    fd_entry.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    (&raw mut info).cast::<c_void>(),
                    sock_fd_info_size,
                );
                (res, info)
            };
            if rc < sock_fd_info_size {
                continue;
            }
            let kind = sinfo.psi.soi_kind;
            if kind != SOCKINFO_IN && kind != SOCKINFO_TCP {
                continue;
            }
            if sinfo.psi.soi_protocol != want_proto {
                continue;
            }
            let lport = u16::from_be((sinfo.psi.insi.insi_lport & 0xFFFF) as u16);
            if lport != want_port {
                continue;
            }

            let vflag = sinfo.psi.insi.insi_vflag;
            let exact_match = match local_addr.ip() {
                IpAddr::V4(v4) if (vflag & INI_IPV4) != 0 => {
                    let addr_bytes = &sinfo.psi.insi.insi_laddr[12..16];
                    if addr_bytes == v4.octets() {
                        true
                    } else if addr_bytes == [0, 0, 0, 0] {
                        fallback_match = Some((pid as u32, macos_pid_uid(pid)));
                        false
                    } else {
                        false
                    }
                }
                IpAddr::V6(v6) if (vflag & INI_IPV6) != 0 => {
                    if sinfo.psi.insi.insi_laddr == v6.octets() {
                        true
                    } else if sinfo.psi.insi.insi_laddr == [0_u8; 16] {
                        fallback_match = Some((pid as u32, macos_pid_uid(pid)));
                        false
                    } else {
                        false
                    }
                }
                _ => false,
            };

            if exact_match {
                return Some(macos_build_process_info(pid as u32, macos_pid_uid(pid)));
            }
        }
    }

    fallback_match.map(|(pid, uid)| macos_build_process_info(pid, uid))
}

#[cfg(target_os = "macos")]
fn macos_pid_uid(pid: libc::pid_t) -> u32 {
    #[allow(unsafe_code)]
    unsafe {
        let mut bsd: libc::proc_bsdinfo = std::mem::zeroed();
        let sz = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(0);
        let rc = libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut bsd).cast::<std::ffi::c_void>(),
            sz,
        );
        if rc >= sz { bsd.pbi_uid } else { 0 }
    }
}

#[cfg(target_os = "macos")]
fn macos_build_process_info(pid: u32, uid: u32) -> ProcessInfo {
    let mut path_buf = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];

    #[allow(unsafe_code)]
    let len = unsafe {
        libc::proc_pidpath(
            pid.cast_signed(),
            path_buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            u32::try_from(path_buf.len()).unwrap_or(4096),
        )
    };
    let exe_path = if len > 0 {
        let slice = &path_buf[..(len as usize).min(path_buf.len())];
        Some(String::from_utf8_lossy(slice).into_owned())
    } else {
        None
    };
    let name = exe_path
        .as_deref()
        .map_or_else(|| format!("pid-{pid}"), extract_exe_basename);
    ProcessInfo {
        pid,
        uid,
        name,
        exe_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_basename_extraction_handles_windows_and_macos_paths() {
        assert_eq!(
            extract_exe_basename(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            "chrome.exe"
        );
        assert_eq!(
            extract_exe_basename("C:/Users/Alice/AppData/Local/Discord/Discord.exe"),
            "Discord.exe"
        );
        assert_eq!(
            extract_exe_basename("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            "Google Chrome"
        );
        assert_eq!(extract_exe_basename("curl.exe"), "curl.exe");
    }

    #[test]
    fn custom_process_lookup_hook_resolves_android_package_and_uid() {
        let hook: ProcessLookupHook = Arc::new(|addr, net| {
            (addr.port() == 43210 && net == Network::Tcp).then(|| ProcessInfo {
                pid: 1234,
                uid: 10245,
                name: "com.android.chrome".to_owned(),
                exe_path: None,
            })
        });
        set_process_lookup_hook(Some(hook));
        let found =
            lookup_process_by_socket("127.0.0.1:43210".parse().unwrap(), Network::Tcp).unwrap();
        assert_eq!(found.uid, 10245);
        assert_eq!(found.name, "com.android.chrome");
        set_process_lookup_hook(None);
    }
}
