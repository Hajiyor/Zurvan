use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use bytes::Bytes;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_ITEMS, FreeLibrary, GetLastError, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, LoadLibraryW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent, WaitForMultipleObjects,
};
use windows_sys::core::GUID;
use zurvan_common::{Result, ZurvanError};

use crate::device::{TunConfig, TunDevice, validate_tun_config};

const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;

const RX_CHANNEL_CAPACITY: usize = 4096;

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> WintunAdapterHandle;
type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
type FnStartSession = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *const u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

struct WintunApi {
    module: HMODULE,
    create_adapter: FnCreateAdapter,
    open_adapter: FnOpenAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    get_read_wait_event: FnGetReadWaitEvent,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
}

#[allow(unsafe_code)]
unsafe impl Send for WintunApi {}
#[allow(unsafe_code)]
unsafe impl Sync for WintunApi {}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            #[allow(unsafe_code)]
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

impl WintunApi {
    fn load() -> Result<(Self, PathBuf)> {
        for path in wintun_search_paths() {
            if !path.is_file() {
                continue;
            }
            let wide: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            #[allow(unsafe_code)]
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !module.is_null() {
                match Self::bind_symbols(module) {
                    Ok(api) => return Ok((api, path)),
                    Err(err) => {
                        #[allow(unsafe_code)]
                        unsafe {
                            let _ = FreeLibrary(module);
                        }
                        return Err(err);
                    }
                }
            }

            #[allow(unsafe_code)]
            let err = unsafe { GetLastError() };
            debug!(path = %path.display(), win32_err = err, "failed to load candidate wintun.dll");
        }

        let sys_wide: Vec<u16> = "wintun.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        #[allow(unsafe_code)]
        let module = unsafe {
            LoadLibraryExW(
                sys_wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if !module.is_null() {
            match Self::bind_symbols(module) {
                Ok(api) => return Ok((api, PathBuf::from("System32\\wintun.dll"))),
                Err(err) => {
                    #[allow(unsafe_code)]
                    unsafe {
                        let _ = FreeLibrary(module);
                    }
                    return Err(err);
                }
            }
        }

        #[allow(unsafe_code)]
        let last_err = unsafe { GetLastError() };

        Err(ZurvanError::Other(format!(
            "failed to load wintun.dll (Win32 error {last_err}); place wintun.dll next to zurvan.exe or in %LOCALAPPDATA%\\Zurvan\\wintun.dll"
        )))
    }

    fn bind_symbols(module: HMODULE) -> Result<Self> {
        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let c_name = concat!($name, "\0");

                #[allow(unsafe_code)]
                let sym = unsafe { GetProcAddress(module, c_name.as_ptr()) }.ok_or_else(|| {
                    ZurvanError::Other(format!("wintun.dll is missing required symbol '{}'", $name))
                })?;

                #[allow(unsafe_code)]
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(sym)
                }
            }};
        }

        Ok(Self {
            module,
            create_adapter: load_sym!("WintunCreateAdapter", FnCreateAdapter),
            open_adapter: load_sym!("WintunOpenAdapter", FnOpenAdapter),
            close_adapter: load_sym!("WintunCloseAdapter", FnCloseAdapter),
            get_adapter_luid: load_sym!("WintunGetAdapterLUID", FnGetAdapterLuid),
            start_session: load_sym!("WintunStartSession", FnStartSession),
            end_session: load_sym!("WintunEndSession", FnEndSession),
            get_read_wait_event: load_sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent),
            receive_packet: load_sym!("WintunReceivePacket", FnReceivePacket),
            release_receive_packet: load_sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket),
            allocate_send_packet: load_sym!("WintunAllocateSendPacket", FnAllocateSendPacket),
            send_packet: load_sym!("WintunSendPacket", FnSendPacket),
        })
    }
}

fn wintun_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        paths.push(dir.join("wintun.dll"));
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        paths.push(
            PathBuf::from(local_app_data)
                .join("Zurvan")
                .join("wintun.dll"),
        );
    }
    paths
}

pub fn find_wintun_dll() -> Option<PathBuf> {
    for path in wintun_search_paths() {
        if path.is_file() {
            return Some(path);
        }
    }

    let wide: Vec<u16> = "wintun.dll"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    #[allow(unsafe_code)]
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if !module.is_null() {
        #[allow(unsafe_code)]
        unsafe {
            let _ = FreeLibrary(module);
        }
        return Some(PathBuf::from("System32\\wintun.dll"));
    }
    None
}

pub fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();

    #[allow(unsafe_code)]
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if opened == 0 || token.is_null() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4);

    #[allow(unsafe_code)]
    let ok = unsafe {
        let res = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast::<c_void>(),
            size,
            &raw mut ret_len,
        );
        let _ = CloseHandle(token);
        res
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

fn deterministic_adapter_guid(name: &str) -> GUID {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for b in b"zurvan-wintun-v1:".iter().chain(name.as_bytes()) {
        h1 ^= u64::from(*b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0100_0000_01b3) ^ u64::from(*b);
    }
    let b1 = h1.to_le_bytes();
    let b2 = h2.to_le_bytes();
    GUID {
        data1: u32::from_le_bytes([b1[0], b1[1], b1[2], b1[3]]),
        data2: u16::from_le_bytes([b1[4], b1[5]]),
        data3: (u16::from_le_bytes([b1[6], b1[7]]) & 0x0FFF) | 0x4000,
        data4: [
            (b2[0] & 0x3F) | 0x80,
            b2[1],
            b2[2],
            b2[3],
            b2[4],
            b2[5],
            b2[6],
            b2[7],
        ],
    }
}

struct SharedWintun {
    api: WintunApi,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    shutdown_event: HANDLE,
    shutdown_flag: AtomicBool,
}

#[allow(unsafe_code)]
unsafe impl Send for SharedWintun {}
#[allow(unsafe_code)]
unsafe impl Sync for SharedWintun {}

impl Drop for SharedWintun {
    fn drop(&mut self) {
        if !self.session.is_null() {
            #[allow(unsafe_code)]
            unsafe {
                (self.api.end_session)(self.session);
            }
            self.session = std::ptr::null_mut();
        }
        if !self.adapter.is_null() {
            #[allow(unsafe_code)]
            unsafe {
                (self.api.close_adapter)(self.adapter);
            }
            self.adapter = std::ptr::null_mut();
        }
        if !self.shutdown_event.is_null() && self.shutdown_event != INVALID_HANDLE_VALUE {
            #[allow(unsafe_code)]
            unsafe {
                let _ = CloseHandle(self.shutdown_event);
            }
            self.shutdown_event = std::ptr::null_mut();
        }
    }
}

pub struct WindowsTunDevice {
    name: String,
    mtu: u16,
    luid: u64,
    if_index: Option<u32>,
    shared: Arc<SharedWintun>,
    rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    send_lock: std::sync::Mutex<()>,
    reader_thread: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for WindowsTunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsTunDevice")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .field("luid", &self.luid)
            .field("if_index", &self.if_index)
            .finish_non_exhaustive()
    }
}

impl WindowsTunDevice {
    #[allow(clippy::too_many_lines)]
    pub fn open(cfg: &TunConfig) -> Result<Self> {
        validate_tun_config(cfg)?;
        if !is_elevated() {
            return Err(ZurvanError::Other(
                "Windows TUN mode requires Administrator privileges; please run PowerShell or Windows Terminal as Administrator".to_owned(),
            ));
        }

        let (api, dll_path) = WintunApi::load()?;
        let adapter_name = if cfg.name.eq_ignore_ascii_case("zurvan0") {
            "Zurvan".to_owned()
        } else {
            cfg.name.clone()
        };
        let name_w: Vec<u16> = adapter_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let tunnel_type_w: Vec<u16> = "Zurvan".encode_utf16().chain(std::iter::once(0)).collect();
        let guid = deterministic_adapter_guid(&adapter_name);

        #[allow(unsafe_code)]
        let existing = unsafe { (api.open_adapter)(name_w.as_ptr()) };
        if !existing.is_null() {
            debug!(adapter = %adapter_name, "closing stale Wintun adapter before recreating");
            #[allow(unsafe_code)]
            unsafe {
                (api.close_adapter)(existing);
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }

        #[allow(unsafe_code)]
        let mut adapter = unsafe {
            (api.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), &raw const guid)
        };
        if adapter.is_null() {
            #[allow(unsafe_code)]
            let first_err = unsafe { GetLastError() };
            debug!(
                adapter = %adapter_name,
                win32_err = first_err,
                "WintunCreateAdapter with deterministic GUID failed; retrying with OS-assigned GUID"
            );
            #[allow(unsafe_code)]
            {
                adapter = unsafe {
                    (api.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), std::ptr::null())
                };
            }
        }
        if adapter.is_null() {
            #[allow(unsafe_code)]
            let err = unsafe { GetLastError() };
            return Err(ZurvanError::Other(format!(
                "WintunCreateAdapter('{adapter_name}') failed with Win32 error {err}"
            )));
        }

        let mut luid: u64 = 0;

        #[allow(unsafe_code)]
        unsafe {
            (api.get_adapter_luid)(adapter, &raw mut luid);
        }

        let mut if_index: u32 = 0;
        let net_luid = NET_LUID_LH { Value: luid };

        #[allow(unsafe_code)]
        let resolved_idx = unsafe {
            if ConvertInterfaceLuidToIndex(&raw const net_luid, &raw mut if_index) == 0
                && if_index != 0
            {
                Some(if_index)
            } else {
                None
            }
        };

        #[allow(unsafe_code)]
        let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            #[allow(unsafe_code)]
            let err = unsafe {
                let e = GetLastError();
                (api.close_adapter)(adapter);
                e
            };
            return Err(ZurvanError::Other(format!(
                "WintunStartSession failed with Win32 error {err}"
            )));
        }

        #[allow(unsafe_code)]
        let shutdown_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if shutdown_event.is_null() {
            #[allow(unsafe_code)]
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(ZurvanError::Other(
                "CreateEventW for Wintun shutdown event failed".to_owned(),
            ));
        }

        let shared = Arc::new(SharedWintun {
            api,
            adapter,
            session,
            shutdown_event,
            shutdown_flag: AtomicBool::new(false),
        });

        let (tx, rx) = mpsc::channel(RX_CHANNEL_CAPACITY);
        let reader_shared = Arc::clone(&shared);
        let reader_name = adapter_name.clone();
        let reader_thread = std::thread::Builder::new()
            .name(format!("zurvan-wintun-rx-{adapter_name}"))
            .spawn(move || wintun_reader_loop(&reader_shared, &tx, &reader_name))
            .map_err(ZurvanError::Io)?;

        info!(
            adapter = %adapter_name,
            luid,
            if_index = ?resolved_idx,
            dll = %dll_path.display(),
            ring_bytes = WINTUN_RING_CAPACITY,
            "opened live Windows Wintun TUN device"
        );

        Ok(Self {
            name: adapter_name,
            mtu: cfg.mtu,
            luid,
            if_index: resolved_idx,
            shared,
            rx: AsyncMutex::new(rx),
            send_lock: std::sync::Mutex::new(()),
            reader_thread: std::sync::Mutex::new(Some(reader_thread)),
        })
    }

    pub const fn adapter_luid(&self) -> u64 {
        self.luid
    }

    pub const fn interface_index(&self) -> Option<u32> {
        self.if_index
    }
}

fn wintun_reader_loop(shared: &SharedWintun, tx: &mpsc::Sender<Bytes>, adapter_name: &str) {
    #[allow(unsafe_code)]
    let read_event = unsafe { (shared.api.get_read_wait_event)(shared.session) };
    let wait_handles = [read_event, shared.shutdown_event];

    while !shared.shutdown_flag.load(Ordering::Acquire) {
        loop {
            if shared.shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            let mut pkt_size: u32 = 0;

            #[allow(unsafe_code)]
            let pkt_ptr = unsafe { (shared.api.receive_packet)(shared.session, &raw mut pkt_size) };
            if pkt_ptr.is_null() {
                #[allow(unsafe_code)]
                let err = unsafe { GetLastError() };
                if err != ERROR_NO_MORE_ITEMS && !shared.shutdown_flag.load(Ordering::Acquire) {
                    warn!(adapter = %adapter_name, win32_err = err, "WintunReceivePacket error");
                }
                break;
            }

            #[allow(unsafe_code)]
            let packet = unsafe {
                let slice = std::slice::from_raw_parts(pkt_ptr, pkt_size as usize);
                let bytes = Bytes::copy_from_slice(slice);
                (shared.api.release_receive_packet)(shared.session, pkt_ptr);
                bytes
            };

            match tx.try_send(packet) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(adapter = %adapter_name, "Wintun RX queue full; dropping packet");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    debug!(adapter = %adapter_name, "Wintun RX channel closed; exiting reader thread");
                    return;
                }
            }
        }

        #[allow(unsafe_code)]
        let wait_res = unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE) };
        if wait_res == WAIT_OBJECT_0 + 1 {
            return;
        }
    }
}

impl Drop for WindowsTunDevice {
    fn drop(&mut self) {
        self.shared.shutdown_flag.store(true, Ordering::Release);

        #[allow(unsafe_code)]
        unsafe {
            let _ = SetEvent(self.shared.shutdown_event);
        }
        if let Ok(mut slot) = self.reader_thread.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

impl TunDevice for WindowsTunDevice {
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
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or(ZurvanError::Closed("Wintun TUN device closed"))
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            if self.shared.shutdown_flag.load(Ordering::Acquire) {
                return Err(ZurvanError::Closed("Wintun TUN device closed"));
            }
            if packet.is_empty() {
                return Ok(());
            }
            let len = u32::try_from(packet.len()).map_err(|_| {
                ZurvanError::Other(format!(
                    "packet too large for Wintun: {} bytes",
                    packet.len()
                ))
            })?;

            let _guard = self
                .send_lock
                .lock()
                .map_err(|_| ZurvanError::Other("Wintun send lock poisoned".to_owned()))?;

            #[allow(unsafe_code)]
            let allocated = unsafe {
                let dst = (self.shared.api.allocate_send_packet)(self.shared.session, len);
                if dst.is_null() {
                    false
                } else {
                    std::ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                    (self.shared.api.send_packet)(self.shared.session, dst);
                    true
                }
            };
            if !allocated {
                warn!(len, "Wintun send ring full; egress packet rejected");
                return Err(ZurvanError::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "Wintun send ring full",
                )));
            }
            Ok(())
        })
    }
}
