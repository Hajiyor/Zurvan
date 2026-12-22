use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtlsCapabilities {
    pub supported: bool,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsDirection {
    Tx,
    Rx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsVersion {
    Tls12,
    Tls13,
}

pub fn probe_ktls_support() -> KtlsCapabilities {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const TCP_ULP: libc::c_int = 31;

        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) else {
            return KtlsCapabilities {
                supported: false,
                reason: "failed to create probe socket",
            };
        };

        let ulp = b"tls\0";

        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_TCP,
                TCP_ULP,
                ulp.as_ptr().cast::<libc::c_void>(),
                4,
            )
        };
        if rc == 0 {
            return KtlsCapabilities {
                supported: true,
                reason: "kernel tls ULP enabled",
            };
        }
        let err = io::Error::last_os_error();

        match err.raw_os_error() {
            Some(libc::ENOTCONN) => KtlsCapabilities {
                supported: true,
                reason: "kernel tls ULP available (module loaded)",
            },
            Some(libc::ENOENT) => KtlsCapabilities {
                supported: false,
                reason: "kernel tls module not loaded (`modprobe tls`)",
            },
            _ => KtlsCapabilities {
                supported: false,
                reason: "kernel tls ULP unavailable",
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = io::ErrorKind::Unsupported;
        KtlsCapabilities {
            supported: false,
            reason: "kTLS is only supported on Linux",
        }
    }
}

#[cfg(target_os = "linux")]
pub fn enable_ktls_ulp(fd: std::os::unix::io::RawFd) -> io::Result<()> {
    const TCP_ULP: libc::c_int = 31;
    let ulp = b"tls\0";

    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            ulp.as_ptr().cast::<libc::c_void>(),
            4,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_RX: libc::c_int = 2;
#[cfg(target_os = "linux")]
const TLS_1_2_VERSION: u16 = 0x0303;
#[cfg(target_os = "linux")]
const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(target_os = "linux")]
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[cfg(target_os = "linux")]
#[repr(C)]
struct TlsCryptoInfo {
    version: u16,
    cipher_type: u16,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoAesGcm128 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoAesGcm256 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoChaCha20Poly1305 {
    info: TlsCryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    salt: [u8; 0],
    rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, clippy::too_many_lines)]
pub fn install_ktls_keys(
    fd: std::os::unix::io::RawFd,
    direction: KtlsDirection,
    cipher: KtlsCipher,
    key: &[u8],
    iv: &[u8],
    salt: &[u8],
    rec_seq: u64,
) -> io::Result<()> {
    install_ktls_keys_versioned(
        fd,
        KtlsVersion::Tls13,
        direction,
        cipher,
        key,
        iv,
        salt,
        rec_seq,
    )
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, clippy::too_many_arguments, clippy::too_many_lines)]
pub fn install_ktls_keys_versioned(
    fd: std::os::unix::io::RawFd,
    version: KtlsVersion,
    direction: KtlsDirection,
    cipher: KtlsCipher,
    key: &[u8],
    iv: &[u8],
    salt: &[u8],
    rec_seq: u64,
) -> io::Result<()> {
    let tls_version = match version {
        KtlsVersion::Tls12 => TLS_1_2_VERSION,
        KtlsVersion::Tls13 => TLS_1_3_VERSION,
    };
    let opt = match direction {
        KtlsDirection::Tx => TLS_TX,
        KtlsDirection::Rx => TLS_RX,
    };
    let seq = rec_seq.to_be_bytes();

    let rc = match cipher {
        KtlsCipher::Aes128Gcm => {
            if key.len() != 16 || iv.len() != 8 || salt.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AES-128-GCM kTLS requires 16B key, 8B iv, 4B salt",
                ));
            }
            let mut info = Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version: tls_version,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq: seq,
            };
            info.iv.copy_from_slice(iv);
            info.key.copy_from_slice(key);
            info.salt.copy_from_slice(salt);
            unsafe {
                libc::setsockopt(
                    fd,
                    SOL_TLS,
                    opt,
                    (&raw const info).cast::<libc::c_void>(),
                    std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t,
                )
            }
        }
        KtlsCipher::Aes256Gcm => {
            if key.len() != 32 || iv.len() != 8 || salt.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AES-256-GCM kTLS requires 32B key, 8B iv, 4B salt",
                ));
            }
            let mut info = Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version: tls_version,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq: seq,
            };
            info.iv.copy_from_slice(iv);
            info.key.copy_from_slice(key);
            info.salt.copy_from_slice(salt);
            unsafe {
                libc::setsockopt(
                    fd,
                    SOL_TLS,
                    opt,
                    (&raw const info).cast::<libc::c_void>(),
                    std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t,
                )
            }
        }
        KtlsCipher::ChaCha20Poly1305 => {
            if key.len() != 32 || iv.len() != 12 || !salt.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ChaCha20-Poly1305 kTLS requires 32B key, 12B iv, 0B salt",
                ));
            }
            let mut info = Tls12CryptoInfoChaCha20Poly1305 {
                info: TlsCryptoInfo {
                    version: tls_version,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: [0; 12],
                key: [0; 32],
                salt: [],
                rec_seq: seq,
            };
            info.iv.copy_from_slice(iv);
            info.key.copy_from_slice(key);
            unsafe {
                libc::setsockopt(
                    fd,
                    SOL_TLS,
                    opt,
                    (&raw const info).cast::<libc::c_void>(),
                    std::mem::size_of::<Tls12CryptoInfoChaCha20Poly1305>() as libc::socklen_t,
                )
            }
        }
    };

    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
