pub mod io_uring;
pub mod ktls;
pub mod splice;

pub use io_uring::{AdaptiveIoBackend, IoUringCapabilities, probe_io_uring_support};
pub use ktls::{KtlsCapabilities, KtlsCipher, KtlsDirection, KtlsVersion, probe_ktls_support};
pub use splice::LinuxSpliceFastPath;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelOffloadCaps {
    pub splice_supported: bool,
    pub ktls: KtlsCapabilities,
    pub io_uring: IoUringCapabilities,
}

impl KernelOffloadCaps {
    pub fn detect() -> Self {
        Self {
            splice_supported: cfg!(target_os = "linux"),
            ktls: probe_ktls_support(),
            io_uring: probe_io_uring_support(),
        }
    }
}
