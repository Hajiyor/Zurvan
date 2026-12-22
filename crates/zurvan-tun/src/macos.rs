use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use bytes::Bytes;
use tokio::io::unix::AsyncFd;
use tracing::info;
use zurvan_common::{Result, ZurvanError};

use crate::device::{TunConfig, TunDevice, validate_tun_config};

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const UTUN_HEADER_LEN: usize = 4;

pub fn is_root() -> bool {
    #[allow(unsafe_code)]
    unsafe {
        libc::geteuid() == 0
    }
}

#[derive(Debug)]
pub struct MacOsTunDevice {
    name: String,
    mtu: u16,
    fd: AsyncFd<OwnedFd>,
}

impl MacOsTunDevice {
    pub fn open(cfg: &TunConfig) -> Result<Self> {
        validate_tun_config(cfg)?;
        if cfg.raw_fd.is_none() && !is_root() {
            return Err(ZurvanError::Other(
                "macOS TUN mode requires root privileges; please run with `sudo`".to_owned(),
            ));
        }

        let (owned_fd, actual_name) = if let Some(raw) = cfg.raw_fd {
            set_nonblocking_cloexec(raw)?;

            #[allow(unsafe_code)]
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let name = get_utun_ifname(fd.as_raw_fd()).unwrap_or_else(|_| cfg.name.clone());
            (fd, name)
        } else {
            open_utun_socket(&cfg.name)?
        };

        #[allow(unsafe_code)]
        let async_fd = unsafe { AsyncFd::register(owned_fd) }
            .map_err(|e| ZurvanError::Other(e.to_string()))?;
        info!(
            interface = %actual_name,
            mtu = cfg.mtu,
            "opened live macOS utun device"
        );

        Ok(Self {
            name: actual_name,
            mtu: cfg.mtu,
            fd: async_fd,
        })
    }
}

fn open_utun_socket(requested_name: &str) -> Result<(OwnedFd, String)> {
    #[allow(unsafe_code)]
    let raw_fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(ZurvanError::Io(io::Error::last_os_error()));
    }

    #[allow(unsafe_code)]
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    #[allow(unsafe_code)]
    let ctl_id = unsafe {
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (dst, &src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
            *dst = src as libc::c_char;
        }
        if libc::ioctl(owned_fd.as_raw_fd(), libc::CTLIOCGINFO, &raw mut info) < 0 {
            return Err(ZurvanError::Io(io::Error::last_os_error()));
        }
        info.ctl_id
    };

    let sc_unit: u32 = requested_name
        .strip_prefix("utun")
        .and_then(|s| s.parse::<u32>().ok())
        .map_or(0, |n| n.saturating_add(1));

    let addr = libc::sockaddr_ctl {
        sc_len: u8::try_from(std::mem::size_of::<libc::sockaddr_ctl>()).unwrap_or(32),
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };

    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_ctl>()).unwrap_or(32),
        )
    };
    if rc < 0 {
        return Err(ZurvanError::Io(io::Error::last_os_error()));
    }

    let actual_name = get_utun_ifname(owned_fd.as_raw_fd())?;
    set_nonblocking_cloexec(owned_fd.as_raw_fd())?;
    Ok((owned_fd, actual_name))
}

fn get_utun_ifname(raw_fd: libc::c_int) -> Result<String> {
    let mut name_buf = [0_u8; libc::IFNAMSIZ];
    let mut name_len = u32::try_from(name_buf.len()).unwrap_or(16);

    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut name_len,
        )
    };
    if rc < 0 {
        return Err(ZurvanError::Io(io::Error::last_os_error()));
    }
    let nul_pos = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_len as usize);
    Ok(String::from_utf8_lossy(&name_buf[..nul_pos]).into_owned())
}

fn set_nonblocking_cloexec(raw_fd: libc::c_int) -> Result<()> {
    #[allow(unsafe_code)]
    unsafe {
        let flags = libc::fcntl(raw_fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(ZurvanError::Io(io::Error::last_os_error()));
        }
        let fd_flags = libc::fcntl(raw_fd, libc::F_GETFD);
        if fd_flags >= 0 {
            let _ = libc::fcntl(raw_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }
    }
    Ok(())
}

impl TunDevice for MacOsTunDevice {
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
            let mut buf = vec![0_u8; usize::from(self.mtu) + 64 + UTUN_HEADER_LEN];
            loop {
                let mut guard = self.fd.readable().await.map_err(ZurvanError::Io)?;
                let raw_fd = self.fd.get_ref().as_raw_fd();

                #[allow(unsafe_code)]
                let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        continue;
                    }
                    return Err(ZurvanError::Io(err));
                }
                let n = n as usize;
                if n == 0 {
                    return Err(ZurvanError::Closed("macOS utun device closed"));
                }
                if n <= UTUN_HEADER_LEN {
                    continue;
                }
                return Ok(Bytes::copy_from_slice(&buf[UTUN_HEADER_LEN..n]));
            }
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            if packet.is_empty() {
                return Ok(());
            }
            let family: u32 = match packet[0] >> 4 {
                4 => libc::AF_INET as u32,
                6 => libc::AF_INET6 as u32,
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported IP version for macOS utun packet: {other}"
                    )));
                }
            };
            let header = family.to_be_bytes();

            loop {
                let mut guard = self.fd.writable().await.map_err(ZurvanError::Io)?;
                let raw_fd = self.fd.get_ref().as_raw_fd();
                let iov = [
                    libc::iovec {
                        iov_base: header.as_ptr().cast_mut().cast::<libc::c_void>(),
                        iov_len: UTUN_HEADER_LEN,
                    },
                    libc::iovec {
                        iov_base: packet.as_ptr().cast_mut().cast::<libc::c_void>(),
                        iov_len: packet.len(),
                    },
                ];

                #[allow(unsafe_code)]
                let n = unsafe { libc::writev(raw_fd, iov.as_ptr(), 2) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        continue;
                    }
                    return Err(ZurvanError::Io(err));
                }
                return Ok(());
            }
        })
    }
}
