use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use libloading::{Library, Symbol};

pub const WINDIVERT_LAYER_NETWORK: c_int = 0;
pub const WINDIVERT_LAYER_SOCKET: c_int = 3;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

pub const WINDIVERT_SHUTDOWN_RECV: c_int = 0x1;
pub const WINDIVERT_SHUTDOWN_SEND: c_int = 0x2;
pub const WINDIVERT_SHUTDOWN_BOTH: c_int = 0x3;
pub const WINDIVERT_EVENT_SOCKET_BIND: u8 = 3;
pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;
pub const WINDIVERT_EVENT_SOCKET_LISTEN: u8 = 5;
pub const WINDIVERT_EVENT_SOCKET_ACCEPT: u8 = 6;
pub const WINDIVERT_EVENT_SOCKET_CLOSE: u8 = 7;

const INVALID_HANDLE_VALUE: isize = -1;

static CACHED_LIB: Mutex<Option<Arc<WinDivertLib>>> = Mutex::new(None);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertDataSocket {
    pub endpoint: u64,
    pub parent_endpoint: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfield: u64,
    pub data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfield: 0,
            data: [0u8; 64],
        }
    }
}

const _: () = assert!(std::mem::size_of::<WinDivertDataSocket>() <= 64);

impl WinDivertAddress {
    pub fn event(&self) -> u8 {
        ((self.bitfield >> 8) & 0xFF) as u8
    }

    pub fn is_outbound(&self) -> bool {
        ((self.bitfield >> 17) & 1) != 0
    }

    pub fn is_loopback(&self) -> bool {
        ((self.bitfield >> 18) & 1) != 0
    }

    pub fn is_ipv6(&self) -> bool {
        ((self.bitfield >> 20) & 1) != 0
    }

    pub fn flip_direction(&mut self) {
        self.bitfield ^= 1u64 << 17;
        self.bitfield &= !(0b111u64 << 21);
    }

    pub fn socket_data(&self) -> WinDivertDataSocket {
        // SAFETY: WinDivertDataSocket is <= 64 bytes and POD.
        unsafe { std::ptr::read_unaligned(self.data.as_ptr() as *const WinDivertDataSocket) }
    }
}

pub fn windivert_addr_to_ip(addr: [u32; 4], is_ipv6: bool) -> IpAddr {
    if !is_ipv6 || (addr[3] == 0 && addr[2] == 0 && addr[1] == 0x0000_FFFF) {
        IpAddr::V4(Ipv4Addr::from(addr[0]))
    } else {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&addr[3].to_be_bytes());
        bytes[4..8].copy_from_slice(&addr[2].to_be_bytes());
        bytes[8..12].copy_from_slice(&addr[1].to_be_bytes());
        bytes[12..16].copy_from_slice(&addr[0].to_be_bytes());
        IpAddr::V6(Ipv6Addr::from(bytes))
    }
}

type FnWinDivertOpen =
    unsafe extern "system" fn(*const c_char, c_int, i16, u64) -> *mut c_void;
type FnWinDivertRecv = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    c_uint,
    *mut c_uint,
    *mut WinDivertAddress,
) -> c_int;
type FnWinDivertSend = unsafe extern "system" fn(
    *mut c_void,
    *const c_void,
    c_uint,
    *mut c_uint,
    *const WinDivertAddress,
) -> c_int;
type FnWinDivertShutdown = unsafe extern "system" fn(*mut c_void, c_int) -> c_int;
type FnWinDivertClose = unsafe extern "system" fn(*mut c_void) -> c_int;
type FnWinDivertCalcChecksums =
    unsafe extern "system" fn(*mut c_void, c_uint, *mut WinDivertAddress, u64) -> c_uint;

pub struct WinDivertLib {
    _lib: Library,
    open_fn: FnWinDivertOpen,
    recv_fn: FnWinDivertRecv,
    send_fn: FnWinDivertSend,
    shutdown_fn: FnWinDivertShutdown,
    close_fn: FnWinDivertClose,
    calc_checksums_fn: FnWinDivertCalcChecksums,
}

// SAFETY: WinDivert.dll functions are thread-safe per WinDivert documentation.
unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

#[cfg(windows)]
fn load_library_restricted(path: &Path) -> Result<Library, libloading::Error> {
    use libloading::os::windows::{
        Library as WinLibrary, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    unsafe { WinLibrary::load_with_flags(path, flags).map(Library::from) }
}

#[cfg(not(windows))]
fn load_library_restricted(path: &Path) -> Result<Library, libloading::Error> {
    unsafe { Library::new(path) }
}

impl WinDivertLib {
    pub fn candidate_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                paths.push(dir.join("WinDivert.dll"));
                paths.push(dir.join("windivert").join("WinDivert.dll"));
                paths.push(dir.join("resources").join("windivert").join("WinDivert.dll"));
            }
        }
        #[cfg(debug_assertions)]
        if let Ok(cwd) = std::env::current_dir() {
            paths.push(cwd.join("src-tauri").join("windivert").join("WinDivert.dll"));
            paths.push(cwd.join("windivert").join("WinDivert.dll"));
            paths.push(cwd.join("WinDivert.dll"));
        }
        paths
    }

    pub fn is_available() -> bool {
        Self::load().is_ok()
    }

    pub fn load() -> Result<Arc<Self>, String> {
        if let Ok(guard) = CACHED_LIB.lock() {
            if let Some(lib) = guard.as_ref() {
                return Ok(Arc::clone(lib));
            }
        }

        let mut last_err = String::new();
        for path in Self::candidate_paths() {
            if !path.is_absolute() || !path.is_file() {
                continue;
            }
            let loaded = load_library_restricted(&path);
            match loaded {
                Ok(lib) => {
                    unsafe {
                        let open_fn: Symbol<FnWinDivertOpen> = lib
                            .get(b"WinDivertOpen\0")
                            .map_err(|e| format!("Missing WinDivertOpen: {e}"))?;
                        let recv_fn: Symbol<FnWinDivertRecv> = lib
                            .get(b"WinDivertRecv\0")
                            .map_err(|e| format!("Missing WinDivertRecv: {e}"))?;
                        let send_fn: Symbol<FnWinDivertSend> = lib
                            .get(b"WinDivertSend\0")
                            .map_err(|e| format!("Missing WinDivertSend: {e}"))?;
                        let shutdown_fn: Symbol<FnWinDivertShutdown> = lib
                            .get(b"WinDivertShutdown\0")
                            .map_err(|e| format!("Missing WinDivertShutdown: {e}"))?;
                        let close_fn: Symbol<FnWinDivertClose> = lib
                            .get(b"WinDivertClose\0")
                            .map_err(|e| format!("Missing WinDivertClose: {e}"))?;
                        let calc_checksums_fn: Symbol<FnWinDivertCalcChecksums> = lib
                            .get(b"WinDivertHelperCalcChecksums\0")
                            .map_err(|e| format!("Missing WinDivertHelperCalcChecksums: {e}"))?;

                        let open_ptr = *open_fn;
                        let recv_ptr = *recv_fn;
                        let send_ptr = *send_fn;
                        let shutdown_ptr = *shutdown_fn;
                        let close_ptr = *close_fn;
                        let calc_ptr = *calc_checksums_fn;

                        let arc = Arc::new(Self {
                            _lib: lib,
                            open_fn: open_ptr,
                            recv_fn: recv_ptr,
                            send_fn: send_ptr,
                            shutdown_fn: shutdown_ptr,
                            close_fn: close_ptr,
                            calc_checksums_fn: calc_ptr,
                        });
                        if let Ok(mut guard) = CACHED_LIB.lock() {
                            *guard = Some(Arc::clone(&arc));
                        }
                        return Ok(arc);
                    }
                }
                Err(e) => {
                    last_err = format!("{}: {e}", path.display());
                }
            }
        }
        Err(format!(
            "WinDivert.dll not found. Run scripts/fetch-windivert.ps1 to download official WinDivert 2.2.2 binaries. Last error: {last_err}"
        ))
    }

    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: c_int,
        priority: i16,
        flags: u64,
    ) -> Result<WinDivertHandle, String> {
        let c_filter = CString::new(filter).map_err(|_| "Invalid NUL in WinDivert filter")?;
        let raw = unsafe { (self.open_fn)(c_filter.as_ptr(), layer, priority, flags) };
        if raw.is_null() || (raw as isize) == INVALID_HANDLE_VALUE {
            let os_err = std::io::Error::last_os_error();
            return Err(format!(
                "WinDivertOpen(layer={layer}) failed: {os_err}. Ensure ChaosWire runs as Administrator and WinDivert64.sys is next to WinDivert.dll."
            ));
        }
        Ok(WinDivertHandle {
            lib: Arc::clone(self),
            handle: raw,
        })
    }
}

pub struct WinDivertHandle {
    lib: Arc<WinDivertLib>,
    handle: *mut c_void,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, WinDivertAddress), std::io::Error> {
        let mut recv_len: c_uint = 0;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            (self.lib.recv_fn)(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as c_uint,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok((recv_len as usize, addr))
        }
    }

    pub fn recv_event_only(&self) -> Result<WinDivertAddress, std::io::Error> {
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            (self.lib.recv_fn)(
                self.handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut addr,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(addr)
        }
    }

    pub fn send(&self, packet: &[u8], addr: &WinDivertAddress) -> Result<usize, std::io::Error> {
        let mut send_len: c_uint = 0;
        let ok = unsafe {
            (self.lib.send_fn)(
                self.handle,
                packet.as_ptr() as *const c_void,
                packet.len() as c_uint,
                &mut send_len,
                addr,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(send_len as usize)
        }
    }

    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress) {
        unsafe {
            (self.lib.calc_checksums_fn)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as c_uint,
                addr,
                0,
            );
        }
    }

    pub fn shutdown_recv(&self) {
        unsafe {
            (self.lib.shutdown_fn)(self.handle, WINDIVERT_SHUTDOWN_RECV);
        }
    }

    pub fn shutdown_send(&self) {
        unsafe {
            (self.lib.shutdown_fn)(self.handle, WINDIVERT_SHUTDOWN_SEND);
        }
    }

    pub fn shutdown(&self) {
        unsafe {
            (self.lib.shutdown_fn)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        unsafe {
            (self.lib.shutdown_fn)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
            (self.lib.close_fn)(self.handle);
        }
    }
}
