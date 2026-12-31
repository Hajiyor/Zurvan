use std::path::PathBuf;

#[cfg(unix)]
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdsAddress {
    Path { path: PathBuf, mode: Option<u32> },
    Abstract(String),
    PaddedAbstract(String),
}

impl UdsAddress {
    pub fn parse(spec: &str) -> Option<Self> {
        let trimmed = spec.trim();
        if let Some(rest) = trimmed.strip_prefix("@@") {
            return Some(Self::PaddedAbstract(rest.to_owned()));
        }
        if let Some(rest) = trimmed.strip_prefix('@') {
            return Some(Self::Abstract(rest.to_owned()));
        }
        if trimmed.starts_with('/') {
            if let Some((p, mode_str)) = trimmed.rsplit_once(',')
                && let Ok(mode) = u32::from_str_radix(mode_str.trim(), 8)
            {
                return Some(Self::Path {
                    path: PathBuf::from(p),
                    mode: Some(mode),
                });
            }
            return Some(Self::Path {
                path: PathBuf::from(trimmed),
                mode: None,
            });
        }
        None
    }
}

#[cfg(unix)]
pub fn bind_uds_listener(addr: &UdsAddress) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt as _;

    match addr {
        UdsAddress::Path { path, mode } => {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                use std::os::unix::fs::FileTypeExt as _;
                if !meta.file_type().is_socket() {
                    return Err(ZurvanError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("refusing to remove non-socket path: {}", path.display()),
                    )));
                }
                std::fs::remove_file(path).map_err(ZurvanError::Io)?;
            }
            let listener = tokio::net::UnixListener::bind(path).map_err(ZurvanError::Io)?;
            if let Some(m) = mode {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(*m))
                    .map_err(ZurvanError::Io)?;
            }
            Ok(listener)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        UdsAddress::Abstract(name) => {
            use std::os::unix::ffi::OsStrExt as _;
            let mut raw = Vec::with_capacity(1 + name.len());
            raw.push(0);
            raw.extend_from_slice(name.as_bytes());
            let os_path = std::ffi::OsStr::from_bytes(&raw);
            tokio::net::UnixListener::bind(os_path).map_err(ZurvanError::Io)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        UdsAddress::PaddedAbstract(name) => {
            use std::os::unix::ffi::OsStrExt as _;
            if name.len() > 107 {
                return Err(ZurvanError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "abstract Unix socket name exceeds 107 bytes",
                )));
            }
            let mut raw = vec![0_u8; 108];
            raw[1..=name.len()].copy_from_slice(name.as_bytes());
            let os_path = std::ffi::OsStr::from_bytes(&raw);
            tokio::net::UnixListener::bind(os_path).map_err(ZurvanError::Io)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        UdsAddress::Abstract(_) | UdsAddress::PaddedAbstract(_) => {
            Err(ZurvanError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "abstract Unix domain sockets are only supported on Linux/Android",
            )))
        }
    }
}

#[cfg(unix)]
pub async fn connect_uds(addr: &UdsAddress) -> Result<tokio::net::UnixStream> {
    match addr {
        UdsAddress::Path { path, .. } => tokio::net::UnixStream::connect(path)
            .await
            .map_err(ZurvanError::Io),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        UdsAddress::Abstract(name) => {
            use std::os::unix::ffi::OsStrExt as _;
            let mut raw = Vec::with_capacity(1 + name.len());
            raw.push(0);
            raw.extend_from_slice(name.as_bytes());
            let os_path = std::ffi::OsStr::from_bytes(&raw);
            tokio::net::UnixStream::connect(os_path)
                .await
                .map_err(ZurvanError::Io)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        UdsAddress::PaddedAbstract(name) => {
            use std::os::unix::ffi::OsStrExt as _;
            if name.len() > 107 {
                return Err(ZurvanError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "abstract Unix socket name exceeds 107 bytes",
                )));
            }
            let mut raw = vec![0_u8; 108];
            raw[1..=name.len()].copy_from_slice(name.as_bytes());
            let os_path = std::ffi::OsStr::from_bytes(&raw);
            tokio::net::UnixStream::connect(os_path)
                .await
                .map_err(ZurvanError::Io)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        UdsAddress::Abstract(_) | UdsAddress::PaddedAbstract(_) => {
            Err(ZurvanError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "abstract Unix domain sockets are only supported on Linux/Android",
            )))
        }
    }
}
