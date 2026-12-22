use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;
use tracing::warn;
use zurvan_common::{ProxyStream, Result, ZurvanError};

const DIAL_MODE_SEPARATOR: char = ';';
const PASSTHROUGH_TOKEN: &str = "_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialStep {
    pub passthrough: bool,
    pub value: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialModeOption {
    pub only_ipv4: bool,
    pub only_ipv6: bool,
    pub steps: Vec<DialStep>,
}

impl DialModeOption {
    fn applies_to(&self, is_ipv6: bool) -> bool {
        if self.only_ipv4 {
            !is_ipv6
        } else if self.only_ipv6 {
            is_ipv6
        } else {
            true
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialModeOptions {
    pub oob: Vec<DialModeOption>,
    pub ttl: Vec<DialModeOption>,
}

impl DialModeOptions {
    pub fn is_empty(&self) -> bool {
        self.oob.is_empty() && self.ttl.is_empty()
    }

    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let mut opts = Self::default();
        let mut seen: HashSet<String> = HashSet::new();

        for entry in trimmed.split(DIAL_MODE_SEPARATOR) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (name, family, list) = split_dial_mode_option(entry)
                .ok_or_else(|| ZurvanError::Other(format!("unsupported dialMode: {spec}")))?;
            let key = format!("{name}{family}");
            if !seen.insert(key.clone()) {
                return Err(ZurvanError::Other(format!(
                    "duplicate {key} option in dialMode: {spec}"
                )));
            }
            let min_val = u8::from(name == "ttl");
            let steps = parse_dial_mode_list(list, min_val, spec)?;
            let option = DialModeOption {
                only_ipv4: family == "4",
                only_ipv6: family == "6",
                steps,
            };
            if name == "oob" {
                opts.oob.push(option);
            } else {
                opts.ttl.push(option);
            }
        }

        for name in ["oob", "ttl"] {
            if seen.contains(name)
                && (seen.contains(&format!("{name}4")) || seen.contains(&format!("{name}6")))
            {
                return Err(ZurvanError::Other(format!(
                    "dialMode: \"{name}\" cannot be combined with \"{name}4\"/\"{name}6\": {spec}"
                )));
            }
        }

        Ok(opts)
    }

    pub fn steps_for_family(&self, is_ipv6: bool) -> (Vec<DialStep>, Vec<DialStep>) {
        let oob = self
            .oob
            .iter()
            .find(|o| o.applies_to(is_ipv6))
            .map(|o| o.steps.clone())
            .unwrap_or_default();
        let ttl = self
            .ttl
            .iter()
            .find(|o| o.applies_to(is_ipv6))
            .map(|o| o.steps.clone())
            .unwrap_or_default();
        (oob, ttl)
    }
}

fn split_dial_mode_option(entry: &str) -> Option<(&str, &str, &str)> {
    let (prefix, list) = entry.split_once('.')?;
    match prefix {
        "oob" => Some(("oob", "", list)),
        "oob4" => Some(("oob", "4", list)),
        "oob6" => Some(("oob", "6", list)),
        "ttl" => Some(("ttl", "", list)),
        "ttl4" => Some(("ttl", "4", list)),
        "ttl6" => Some(("ttl", "6", list)),
        _ => None,
    }
}

fn parse_dial_mode_list(list: &str, min_val: u8, full_spec: &str) -> Result<Vec<DialStep>> {
    if list.is_empty() {
        return Err(ZurvanError::Other(format!("invalid dialMode: {full_spec}")));
    }
    let mut steps = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part == PASSTHROUGH_TOKEN {
            steps.push(DialStep {
                passthrough: true,
                value: 0,
            });
            continue;
        }
        let n = part
            .parse::<u8>()
            .map_err(|_| ZurvanError::Other(format!("invalid dialMode: {full_spec}")))?;
        if n < min_val {
            return Err(ZurvanError::Other(format!("invalid dialMode: {full_spec}")));
        }
        steps.push(DialStep {
            passthrough: false,
            value: n,
        });
    }
    Ok(steps)
}

static DEFAULT_DIAL_MODE: OnceLock<Mutex<Option<DialModeOptions>>> = OnceLock::new();

pub fn set_default_dial_mode(opts: Option<DialModeOptions>) {
    let cell = DEFAULT_DIAL_MODE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = opts;
    }
}

pub fn default_dial_mode() -> Option<DialModeOptions> {
    let cell = DEFAULT_DIAL_MODE.get_or_init(|| Mutex::new(None));
    cell.lock().ok().and_then(|g| g.clone())
}

fn step_at(steps: &[DialStep], idx: usize) -> Option<u8> {
    steps
        .get(idx)
        .and_then(|s| (!s.passthrough).then_some(s.value))
}

fn peer_is_ipv6(stream: &TcpStream) -> bool {
    match stream.peer_addr().map(|a| a.ip()) {
        Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped().is_none(),
        _ => false,
    }
}

enum WritePhase {
    Idle,
    DrainingRemainder {
        buf: Vec<u8>,
        pos: usize,
        reported: usize,
        restore_ttl: bool,
    },
    RestoringTtl {
        sleep: Pin<Box<tokio::time::Sleep>>,
        reported: usize,
    },
}

pub struct DialModeStream {
    inner: TcpStream,
    oob: Vec<DialStep>,
    ttl: Vec<DialStep>,
    is_ipv6: bool,
    idx: usize,
    max_steps: usize,
    def_ttl: Option<i32>,
    ttl_active: bool,
    sent_bytes: u64,
    phase: WritePhase,
}

impl std::fmt::Debug for DialModeStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialModeStream")
            .field("is_ipv6", &self.is_ipv6)
            .field("idx", &self.idx)
            .field("max_steps", &self.max_steps)
            .finish_non_exhaustive()
    }
}

impl DialModeStream {
    pub fn new(inner: TcpStream, opts: &DialModeOptions) -> Self {
        let is_ipv6 = peer_is_ipv6(&inner);
        let (oob, ttl) = opts.steps_for_family(is_ipv6);
        let max_steps = oob.len().max(ttl.len());
        Self {
            inner,
            oob,
            ttl,
            is_ipv6,
            idx: 0,
            max_steps,
            def_ttl: None,
            ttl_active: false,
            sent_bytes: 0,
            phase: WritePhase::Idle,
        }
    }

    fn restore_default_ttl(&mut self) -> io::Result<()> {
        if !self.ttl_active {
            return Ok(());
        }
        self.ttl_active = false;
        if !check_socket_sent(&self.inner, self.sent_bytes) {
            warn!("dialMode ttl: data not sent yet 1ms after write, restoring default TTL anyway");
        }
        if let Some(def) = self.def_ttl {
            set_socket_ttl(&self.inner, self.is_ipv6, def)?;
        }
        Ok(())
    }
}

impl Drop for DialModeStream {
    fn drop(&mut self) {
        if self.ttl_active {
            let _ = self.restore_default_ttl();
        }
    }
}

impl AsyncRead for DialModeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DialModeStream {
    #[allow(clippy::too_many_lines)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            match &mut this.phase {
                WritePhase::RestoringTtl { sleep, reported } => {
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => {
                            let rep = *reported;
                            this.phase = WritePhase::Idle;
                            this.restore_default_ttl()?;
                            return Poll::Ready(Ok(rep));
                        }
                    }
                }
                WritePhase::DrainingRemainder {
                    buf: rem,
                    pos,
                    reported,
                    restore_ttl,
                } => {
                    while *pos < rem.len() {
                        match Pin::new(&mut this.inner).poll_write(cx, &rem[*pos..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                this.phase = WritePhase::Idle;
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.phase = WritePhase::Idle;
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "write zero draining dialMode remainder",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                *pos += n;
                                this.sent_bytes = this.sent_bytes.saturating_add(n as u64);
                            }
                        }
                    }
                    let rep = *reported;
                    if *restore_ttl {
                        this.phase = WritePhase::RestoringTtl {
                            sleep: Box::pin(tokio::time::sleep(Duration::from_millis(1))),
                            reported: rep,
                        };
                        continue;
                    }
                    this.phase = WritePhase::Idle;
                    return Poll::Ready(Ok(rep));
                }
                WritePhase::Idle => {
                    if this.idx >= this.max_steps {
                        return Pin::new(&mut this.inner).poll_write(cx, buf);
                    }
                    let oob_byte = step_at(&this.oob, this.idx);
                    let ttl_val = step_at(&this.ttl, this.idx);

                    if oob_byte.is_none() && ttl_val.is_none() {
                        match Pin::new(&mut this.inner).poll_write(cx, buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(n)) => {
                                this.idx += 1;
                                this.sent_bytes = this.sent_bytes.saturating_add(n as u64);
                                return Poll::Ready(Ok(n));
                            }
                        }
                    }

                    if let Some(ttl) = ttl_val
                        && !this.ttl_active
                    {
                        if this.def_ttl.is_none() {
                            this.def_ttl = Some(get_socket_ttl(&this.inner, this.is_ipv6)?);
                        }
                        set_socket_ttl(&this.inner, this.is_ipv6, i32::from(ttl))?;
                        this.ttl_active = true;
                    }

                    if let Some(urgent) = oob_byte {
                        match this.inner.poll_write_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(())) => {}
                        }
                        let mut data = Vec::with_capacity(buf.len() + 1);
                        data.extend_from_slice(buf);
                        data.push(urgent);
                        match this
                            .inner
                            .try_io(Interest::WRITABLE, || send_oob_raw(&this.inner, &data))
                        {
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                continue;
                            }
                            Err(err) => {
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(err));
                            }
                            Ok(sent) => {
                                this.idx += 1;
                                this.sent_bytes = this.sent_bytes.saturating_add(sent as u64);
                                let payload_sent = sent.min(buf.len());
                                if payload_sent < buf.len() {
                                    this.phase = WritePhase::DrainingRemainder {
                                        buf: buf[payload_sent..].to_vec(),
                                        pos: 0,
                                        reported: buf.len(),
                                        restore_ttl: this.ttl_active,
                                    };
                                    continue;
                                }
                                if this.ttl_active {
                                    this.phase = WritePhase::RestoringTtl {
                                        sleep: Box::pin(tokio::time::sleep(Duration::from_millis(
                                            1,
                                        ))),
                                        reported: buf.len(),
                                    };
                                    continue;
                                }
                                return Poll::Ready(Ok(buf.len()));
                            }
                        }
                    }

                    match Pin::new(&mut this.inner).poll_write(cx, buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            let _ = this.restore_default_ttl();
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(n)) => {
                            this.idx += 1;
                            this.sent_bytes = this.sent_bytes.saturating_add(n as u64);
                            if this.ttl_active {
                                this.phase = WritePhase::RestoringTtl {
                                    sleep: Box::pin(tokio::time::sleep(Duration::from_millis(1))),
                                    reported: n,
                                };
                                continue;
                            }
                            return Poll::Ready(Ok(n));
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.phase {
                WritePhase::DrainingRemainder { buf, pos, .. } => {
                    while *pos < buf.len() {
                        match Pin::new(&mut this.inner).poll_write(cx, &buf[*pos..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                this.phase = WritePhase::Idle;
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.phase = WritePhase::Idle;
                                let _ = this.restore_default_ttl();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "write zero draining dialMode remainder on shutdown",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                *pos += n;
                                this.sent_bytes = this.sent_bytes.saturating_add(n as u64);
                            }
                        }
                    }
                    this.phase = WritePhase::Idle;
                    let _ = this.restore_default_ttl();
                }
                WritePhase::RestoringTtl { sleep, .. } => match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        this.phase = WritePhase::Idle;
                        let _ = this.restore_default_ttl();
                    }
                },
                WritePhase::Idle => {
                    if this.ttl_active {
                        let _ = this.restore_default_ttl();
                    }
                    return Pin::new(&mut this.inner).poll_shutdown(cx);
                }
            }
        }
    }
}

impl ProxyStream for DialModeStream {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.idx >= self.max_steps && matches!(self.phase, WritePhase::Idle) {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

#[cfg(unix)]
fn get_socket_ttl(stream: &TcpStream, is_ipv6: bool) -> io::Result<i32> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let mut val: libc::c_int = 0;
    let mut len: libc::socklen_t =
        libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&raw mut val).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

#[cfg(unix)]
fn set_socket_ttl(stream: &TcpStream, is_ipv6: bool, ttl: i32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let val: libc::c_int = ttl;
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const val).cast::<libc::c_void>(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn send_oob_raw(stream: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    if data.is_empty() {
        return Ok(0);
    }
    let fd = stream.as_raw_fd();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::send(fd, data.as_ptr().cast::<libc::c_void>(), data.len(), libc::MSG_OOB) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as usize)
}

#[cfg(target_os = "linux")]
fn check_socket_sent(stream: &TcpStream, _sent_bytes: u64) -> bool {
    use std::os::unix::io::AsRawFd;

    const SIOCOUTQNSD: libc::Ioctl = 0x894B;
    let fd = stream.as_raw_fd();
    let mut unsent: libc::c_int = 0;
    #[allow(unsafe_code)]
    let rc = unsafe { libc::ioctl(fd, SIOCOUTQNSD, &raw mut unsent) };
    if rc != 0 {
        return true;
    }
    unsent == 0
}

#[cfg(all(unix, not(target_os = "linux")))]
fn check_socket_sent(stream: &TcpStream, _sent_bytes: u64) -> bool {
    matches!(stream.take_error(), Ok(None))
}

#[cfg(windows)]
fn get_socket_ttl(stream: &TcpStream, is_ipv6: bool) -> io::Result<i32> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_HOPS, SOCKET, SOCKET_ERROR, getsockopt,
    };

    let sock = stream.as_raw_socket() as SOCKET;
    let (level, opt) = if is_ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
    } else {
        (IPPROTO_IP, IP_TTL)
    };
    let mut val: i32 = 0;
    let mut len: i32 = i32::try_from(std::mem::size_of::<i32>()).unwrap_or(4);
    #[allow(unsafe_code)]
    let rc = unsafe { getsockopt(sock, level, opt, (&raw mut val).cast::<u8>(), &raw mut len) };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

#[cfg(windows)]
fn set_socket_ttl(stream: &TcpStream, is_ipv6: bool, ttl: i32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_HOPS, SOCKET, SOCKET_ERROR, setsockopt,
    };

    let sock = stream.as_raw_socket() as SOCKET;
    let (level, opt) = if is_ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
    } else {
        (IPPROTO_IP, IP_TTL)
    };
    let val: i32 = ttl;
    let len = i32::try_from(std::mem::size_of::<i32>()).unwrap_or(4);
    #[allow(unsafe_code)]
    let rc = unsafe { setsockopt(sock, level, opt, (&raw const val).cast::<u8>(), len) };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn send_oob_raw(stream: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        MSG_OOB, SOCKET, SOCKET_ERROR, WSABUF, WSAGetLastError, WSASend, WSAEWOULDBLOCK,
    };

    if data.is_empty() {
        return Ok(0);
    }
    let sock = stream.as_raw_socket() as SOCKET;
    let buf = WSABUF {
        len: u32::try_from(data.len()).unwrap_or(u32::MAX),
        buf: data.as_ptr().cast_mut(),
    };
    let mut sent: u32 = 0;
    #[allow(unsafe_code)]
    let rc = unsafe {
        WSASend(
            sock,
            &raw const buf,
            1,
            &raw mut sent,
            MSG_OOB as u32,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        #[allow(unsafe_code)]
        let code = unsafe { WSAGetLastError() };
        if code == WSAEWOULDBLOCK {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        return Err(io::Error::from_raw_os_error(code));
    }
    Ok(sent as usize)
}

#[cfg(windows)]
fn check_socket_sent(stream: &TcpStream, sent_bytes: u64) -> bool {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SOCKET, WSAIoctl};

    #[repr(C)]
    struct TcpInfoV0 {
        state: u32,
        mss: u32,
        connection_time_ms: u64,
        timestamps_enabled: bool,
        rtt_us: u32,
        min_rtt_us: u32,
        bytes_in_flight: u32,
        cwnd: u32,
        snd_wnd: u32,
        rcv_wnd: u32,
        rcv_buf: u32,
        bytes_out: u64,
        bytes_in: u64,
        bytes_reordered: u32,
        bytes_retrans: u32,
        fast_retrans: u32,
        dup_acks_in: u32,
        timeout_episodes: u32,
        syn_retrans: u8,
    }

    const SIO_TCP_INFO: u32 = 0xD800_0027;
    let sock = stream.as_raw_socket() as SOCKET;
    let version: u32 = 0;
    #[allow(unsafe_code)]
    let mut info: TcpInfoV0 = unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    #[allow(unsafe_code)]
    let rc = unsafe {
        WSAIoctl(
            sock,
            SIO_TCP_INFO,
            (&raw const version).cast::<std::ffi::c_void>(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
            (&raw mut info).cast::<std::ffi::c_void>(),
            u32::try_from(std::mem::size_of::<TcpInfoV0>()).unwrap_or(0),
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc != 0 {
        return true;
    }
    info.bytes_out >= sent_bytes.saturating_add(u64::from(info.bytes_retrans))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn parse_dial_mode_supports_oob_ttl_and_family_filters() {
        let parsed = DialModeOptions::parse("oob.9,8;ttl.1,10").unwrap();
        assert_eq!(parsed.oob.len(), 1);
        assert_eq!(parsed.ttl.len(), 1);
        let (oob, ttl) = parsed.steps_for_family(false);
        assert_eq!(oob.len(), 2);
        assert_eq!(oob[0].value, 9);
        assert_eq!(ttl[0].value, 1);
        assert_eq!(ttl[1].value, 10);

        let fam = DialModeOptions::parse("oob4.0,0;oob6.5,_,8;ttl4.1,_").unwrap();
        let (oob4, ttl4) = fam.steps_for_family(false);
        assert_eq!(oob4.len(), 2);
        assert_eq!(ttl4.len(), 2);
        assert!(ttl4[1].passthrough);
        let (oob6, ttl6) = fam.steps_for_family(true);
        assert_eq!(oob6.len(), 3);
        assert!(oob6[1].passthrough);
        assert_eq!(ttl6.len(), 0);

        assert!(DialModeOptions::parse("oob.0;oob4.1").is_err());
        assert!(DialModeOptions::parse("ttl.0").is_err());
        assert!(DialModeOptions::parse("unknown.1").is_err());
    }

    #[tokio::test]
    async fn dial_mode_stream_sends_oob_and_ttl_writes_without_corrupting_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 64];
            let mut received = Vec::new();
            while received.len() < 11 {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let opts = DialModeOptions::parse("oob.0;ttl.2").unwrap();
        let mut dm = DialModeStream::new(tcp, &opts);
        dm.write_all(b"hello").await.unwrap();
        dm.write_all(b"-world").await.unwrap();

        let got = srv.await.unwrap();
        assert_eq!(got, b"hello-world");
    }
}
