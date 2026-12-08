use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::model::{Direction, ProcessInfo, Protocol};
use crate::packet::ParsedPacket;

pub const CACHE_ENTRY_TTL: Duration = Duration::from_secs(30);
const MIN_OS_REFRESH_INTERVAL: Duration = Duration::from_millis(250);
const PERIODIC_OS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketEventKind {
    Bind,
    Listen,
    ConnectOrAccept,
    Close,
}

#[derive(Debug, Clone, Copy)]
pub struct SocketEvent {
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub pid: u32,
    pub kind: SocketEventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    protocol: Protocol,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LocalPortKey {
    protocol: Protocol,
    local_ip: Option<IpAddr>,
    local_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct FlowOwner {
    pid: u32,
    updated_at: Instant,
}

struct OsSocketEntry {
    protocol: Protocol,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    pid: u32,
    is_listener: bool,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn local_ip_key(ip: IpAddr) -> Option<IpAddr> {
    let norm = normalize_ip(ip);
    if norm.is_unspecified() {
        None
    } else {
        Some(norm)
    }
}

pub struct PidTracker {
    exact_flows: RwLock<HashMap<FlowKey, FlowOwner>>,
    local_ports: RwLock<HashMap<LocalPortKey, FlowOwner>>,
    refresh_requested: AtomicBool,
    refresh_mu: Mutex<()>,
    refresh_cv: Condvar,
}

impl Default for PidTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PidTracker {
    pub fn new() -> Self {
        let tracker = Self {
            exact_flows: RwLock::new(HashMap::with_capacity(2048)),
            local_ports: RwLock::new(HashMap::with_capacity(1024)),
            refresh_requested: AtomicBool::new(false),
            refresh_mu: Mutex::new(()),
            refresh_cv: Condvar::new(),
        };
        tracker.refresh_from_os_tables();
        tracker
    }

    pub fn new_empty() -> Self {
        Self {
            exact_flows: RwLock::new(HashMap::new()),
            local_ports: RwLock::new(HashMap::new()),
            refresh_requested: AtomicBool::new(false),
            refresh_mu: Mutex::new(()),
            refresh_cv: Condvar::new(),
        }
    }

    pub fn record_socket_event(&self, event: SocketEvent) {
        self.record_socket_event_at(event, Instant::now());
    }

    pub fn record_socket_event_at(&self, event: SocketEvent, now: Instant) {
        if event.pid == 0 || event.local_port == 0 {
            return;
        }
        let local_ip = normalize_ip(event.local_ip);
        let remote_ip = normalize_ip(event.remote_ip);
        let lp_key = LocalPortKey {
            protocol: event.protocol,
            local_ip: local_ip_key(local_ip),
            local_port: event.local_port,
        };

        match event.kind {
            SocketEventKind::Close => {
                let mut remove_local_port = event.remote_port == 0;
                if event.remote_port > 0 {
                    if let Ok(mut exact) = self.exact_flows.write() {
                        exact.remove(&FlowKey {
                            protocol: event.protocol,
                            local_ip,
                            local_port: event.local_port,
                            remote_ip,
                            remote_port: event.remote_port,
                        });
                        if event.protocol != Protocol::Tcp {
                            let has_remaining = exact.iter().any(|(k, v)| {
                                k.protocol == event.protocol
                                    && local_ip_key(k.local_ip) == lp_key.local_ip
                                    && k.local_port == event.local_port
                                    && v.pid == event.pid
                            });
                            remove_local_port = !has_remaining;
                        }
                    }
                }
                if remove_local_port {
                    if let Ok(mut lp) = self.local_ports.write() {
                        if lp.get(&lp_key).is_some_and(|owner| owner.pid == event.pid) {
                            lp.remove(&lp_key);
                        }
                    }
                }
            }
            SocketEventKind::Listen => {
                if let Ok(mut lp) = self.local_ports.write() {
                    lp.insert(
                        lp_key,
                        FlowOwner {
                            pid: event.pid,
                            updated_at: now,
                        },
                    );
                }
            }
            SocketEventKind::Bind => {
                if event.protocol != Protocol::Tcp {
                    if let Ok(mut lp) = self.local_ports.write() {
                        lp.insert(
                            lp_key,
                            FlowOwner {
                                pid: event.pid,
                                updated_at: now,
                            },
                        );
                    }
                }
            }
            SocketEventKind::ConnectOrAccept => {
                let owner = FlowOwner {
                    pid: event.pid,
                    updated_at: now,
                };
                if event.remote_port > 0 {
                    if let Ok(mut exact) = self.exact_flows.write() {
                        exact.insert(
                            FlowKey {
                                protocol: event.protocol,
                                local_ip,
                                local_port: event.local_port,
                                remote_ip,
                                remote_port: event.remote_port,
                            },
                            owner,
                        );
                    }
                }
                if event.protocol != Protocol::Tcp {
                    if let Ok(mut lp) = self.local_ports.write() {
                        lp.insert(lp_key, owner);
                    }
                }
            }
        }
    }

    pub fn resolve_packet_pid(&self, parsed: &ParsedPacket, direction: Direction) -> Option<u32> {
        self.resolve_packet_pid_at(parsed, direction, Instant::now())
    }

    pub fn resolve_packet_pid_at(
        &self,
        parsed: &ParsedPacket,
        direction: Direction,
        now: Instant,
    ) -> Option<u32> {
        let (local_ip, local_port, remote_ip, remote_port) = match direction {
            Direction::Outbound | Direction::Both => (
                normalize_ip(parsed.src_ip),
                parsed.src_port,
                normalize_ip(parsed.dst_ip),
                parsed.dst_port,
            ),
            Direction::Inbound => (
                normalize_ip(parsed.dst_ip),
                parsed.dst_port,
                normalize_ip(parsed.src_ip),
                parsed.src_port,
            ),
        };
        if local_port == 0 {
            return None;
        }

        if let Some(pid) = self.lookup_cached_at(
            parsed.protocol,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            now,
        ) {
            return Some(pid);
        }

        self.refresh_requested.store(true, Ordering::Release);
        self.refresh_cv.notify_one();
        None
    }

    fn lookup_cached_at(
        &self,
        protocol: Protocol,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        now: Instant,
    ) -> Option<u32> {
        let is_fresh =
            |owner: &FlowOwner| now.saturating_duration_since(owner.updated_at) < CACHE_ENTRY_TTL;

        if remote_port > 0 {
            if let Ok(exact) = self.exact_flows.read() {
                if let Some(owner) = exact.get(&FlowKey {
                    protocol,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                }) {
                    if is_fresh(owner) {
                        return Some(owner.pid);
                    }
                }
                if !local_ip.is_unspecified() {
                    let unspec = match local_ip {
                        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    };
                    if let Some(owner) = exact.get(&FlowKey {
                        protocol,
                        local_ip: unspec,
                        local_port,
                        remote_ip,
                        remote_port,
                    }) {
                        if is_fresh(owner) {
                            return Some(owner.pid);
                        }
                    }
                }
            }
        }

        if let Ok(lp) = self.local_ports.read() {
            if let Some(specific) = local_ip_key(local_ip) {
                if let Some(owner) = lp.get(&LocalPortKey {
                    protocol,
                    local_ip: Some(specific),
                    local_port,
                }) {
                    if is_fresh(owner) {
                        return Some(owner.pid);
                    }
                }
            }
            if let Some(owner) = lp.get(&LocalPortKey {
                protocol,
                local_ip: None,
                local_port,
            }) {
                if is_fresh(owner) {
                    return Some(owner.pid);
                }
            }
        }
        None
    }

    pub fn notify_stop(&self) {
        self.refresh_cv.notify_all();
    }

    pub fn run_background_refresh_loop(&self, running: &AtomicBool) {
        let mut last_refresh = Instant::now();
        while running.load(Ordering::Relaxed) {
            let guard = match self.refresh_mu.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            let demanded = self.refresh_requested.load(Ordering::Acquire);
            if !demanded && last_refresh.elapsed() < PERIODIC_OS_REFRESH_INTERVAL {
                let wait = PERIODIC_OS_REFRESH_INTERVAL
                    .saturating_sub(last_refresh.elapsed())
                    .min(Duration::from_millis(200));
                let _ = self.refresh_cv.wait_timeout(guard, wait);
                continue;
            }
            drop(guard);

            if !running.load(Ordering::Relaxed) {
                break;
            }

            let elapsed = last_refresh.elapsed();
            if elapsed < MIN_OS_REFRESH_INTERVAL {
                let guard = match self.refresh_mu.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                let _ = self
                    .refresh_cv
                    .wait_timeout(guard, MIN_OS_REFRESH_INTERVAL - elapsed);
                continue;
            }

            self.refresh_requested.store(false, Ordering::Release);
            self.refresh_from_os_tables();
            last_refresh = Instant::now();
        }
    }

    pub fn refresh_from_os_tables(&self) {
        let snapshot_start = Instant::now();
        let snapshot = collect_os_socket_owners();
        let now = Instant::now();
        if let (Ok(mut exact), Ok(mut lp)) = (self.exact_flows.write(), self.local_ports.write()) {
            exact.retain(|_, v| v.updated_at >= snapshot_start);
            lp.retain(|_, v| v.updated_at >= snapshot_start);

            for entry in snapshot {
                if entry.pid == 0 || entry.local_port == 0 {
                    continue;
                }
                let owner = FlowOwner {
                    pid: entry.pid,
                    updated_at: now,
                };
                if entry.protocol == Protocol::Tcp {
                    if entry.is_listener {
                        lp.entry(LocalPortKey {
                            protocol: Protocol::Tcp,
                            local_ip: local_ip_key(entry.local_ip),
                            local_port: entry.local_port,
                        })
                        .or_insert(owner);
                    } else if entry.remote_port > 0 {
                        exact
                            .entry(FlowKey {
                                protocol: Protocol::Tcp,
                                local_ip: normalize_ip(entry.local_ip),
                                local_port: entry.local_port,
                                remote_ip: normalize_ip(entry.remote_ip),
                                remote_port: entry.remote_port,
                            })
                            .or_insert(owner);
                    }
                } else {
                    if entry.remote_port > 0 {
                        exact
                            .entry(FlowKey {
                                protocol: entry.protocol,
                                local_ip: normalize_ip(entry.local_ip),
                                local_port: entry.local_port,
                                remote_ip: normalize_ip(entry.remote_ip),
                                remote_port: entry.remote_port,
                            })
                            .or_insert(owner);
                    }
                    lp.entry(LocalPortKey {
                        protocol: entry.protocol,
                        local_ip: local_ip_key(entry.local_ip),
                        local_port: entry.local_port,
                    })
                    .or_insert(owner);
                }
            }
        }
    }
}

pub fn resolve_descendant_pids(target_pid: u32, procs: &[(u32, u32, Option<u64>)]) -> Vec<u32> {
    let mut children_map: HashMap<u32, Vec<(u32, Option<u64>)>> = HashMap::new();
    let mut creation_map: HashMap<u32, Option<u64>> = HashMap::with_capacity(procs.len());
    for &(pid, ppid, created) in procs {
        creation_map.insert(pid, created);
        children_map.entry(ppid).or_default().push((pid, created));
    }

    let mut visited = HashSet::new();
    let mut queue = vec![(target_pid, creation_map.get(&target_pid).copied().flatten())];
    let mut out = Vec::new();
    while let Some((pid, parent_created)) = queue.pop() {
        if visited.insert(pid) {
            out.push(pid);
            if let Some(kids) = children_map.get(&pid) {
                for &(child_pid, child_created) in kids {
                    let valid_lineage = match (parent_created, child_created) {
                        (Some(pt), Some(ct)) => ct >= pt,
                        _ => true,
                    };
                    if valid_lineage {
                        queue.push((child_pid, child_created));
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out
}

pub fn resolve_target_pids(target_pid: u32, include_children: bool) -> Vec<u32> {
    if !include_children {
        return vec![target_pid];
    }
    let pairs = snapshot_process_parents();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(pid, ppid) in &pairs {
        children_map.entry(ppid).or_default().push(pid);
    }

    let mut candidate_set = HashSet::new();
    let mut stack = vec![target_pid];
    while let Some(pid) = stack.pop() {
        if candidate_set.insert(pid) {
            if let Some(kids) = children_map.get(&pid) {
                for &k in kids {
                    stack.push(k);
                }
            }
        }
    }

    let mut time_cache: HashMap<u32, Option<u64>> = HashMap::with_capacity(candidate_set.len());
    for &pid in &candidate_set {
        time_cache.insert(pid, get_process_creation_time(pid));
    }

    let procs: Vec<(u32, u32, Option<u64>)> = pairs
        .into_iter()
        .filter(|(pid, _)| candidate_set.contains(pid))
        .map(|(pid, ppid)| (pid, ppid, time_cache.get(&pid).copied().flatten()))
        .collect();

    resolve_descendant_pids(target_pid, &procs)
}

#[cfg(windows)]
fn filetime_to_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(windows)]
fn get_process_creation_time(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid <= 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut creation: FILETIME = std::mem::zeroed();
        let mut exit_t: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let ok = GetProcessTimes(h, &mut creation, &mut exit_t, &mut kernel, &mut user);
        CloseHandle(h);
        if ok != 0 {
            Some(filetime_to_u64(creation))
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn get_process_creation_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(windows)]
fn snapshot_process_parents() -> Vec<(u32, u32)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut pairs = Vec::with_capacity(256);
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return pairs;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID > 0 {
                    pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pairs
}

#[cfg(not(windows))]
fn snapshot_process_parents() -> Vec<(u32, u32)> {
    Vec::new()
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn list_processes() -> Vec<ProcessInfo> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let socket_owners = collect_os_socket_owners();
    let mut tcp_counts: HashMap<u32, u32> = HashMap::new();
    let mut udp_counts: HashMap<u32, u32> = HashMap::new();
    for entry in socket_owners {
        match entry.protocol {
            Protocol::Tcp => *tcp_counts.entry(entry.pid).or_insert(0) += 1,
            Protocol::Udp => *udp_counts.entry(entry.pid).or_insert(0) += 1,
            _ => {}
        }
    }

    let mut raw_procs: Vec<(u32, u32, String, String, Option<u64>)> = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..end])
                    .to_string_lossy()
                    .into_owned();

                let mut exe_path = String::new();
                let mut created_at = None;
                if pid > 4 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !h.is_null() {
                        let mut buf = [0u16; 512];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                            exe_path = OsString::from_wide(&buf[..len as usize])
                                .to_string_lossy()
                                .into_owned();
                        }
                        let mut creation: FILETIME = std::mem::zeroed();
                        let mut exit_t: FILETIME = std::mem::zeroed();
                        let mut kernel: FILETIME = std::mem::zeroed();
                        let mut user: FILETIME = std::mem::zeroed();
                        if GetProcessTimes(h, &mut creation, &mut exit_t, &mut kernel, &mut user)
                            != 0
                        {
                            created_at = Some(filetime_to_u64(creation));
                        }
                        CloseHandle(h);
                    }
                }

                if pid > 0 {
                    raw_procs.push((pid, ppid, name, exe_path, created_at));
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let creation_map: HashMap<u32, Option<u64>> = raw_procs
        .iter()
        .map(|&(pid, _, _, _, created)| (pid, created))
        .collect();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(pid, ppid, _, _, child_created) in &raw_procs {
        let parent_created = creation_map.get(&ppid).copied().flatten();
        let valid_lineage = match (parent_created, child_created) {
            (Some(pt), Some(ct)) => ct >= pt,
            _ => true,
        };
        if valid_lineage {
            children_map.entry(ppid).or_default().push(pid);
        }
    }

    let mut out: Vec<ProcessInfo> = raw_procs
        .into_iter()
        .map(|(pid, parent_pid, name, exe_path, _)| {
            let child_pids = children_map.remove(&pid).unwrap_or_default();
            ProcessInfo {
                pid,
                parent_pid,
                name,
                exe_path,
                tcp_connections: *tcp_counts.get(&pid).unwrap_or(&0),
                udp_endpoints: *udp_counts.get(&pid).unwrap_or(&0),
                child_pids,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        let a_net = a.tcp_connections + a.udp_endpoints;
        let b_net = b.tcp_connections + b.udp_endpoints;
        b_net
            .cmp(&a_net)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

#[cfg(not(windows))]
pub fn list_processes() -> Vec<ProcessInfo> {
    Vec::new()
}

#[cfg(windows)]
fn query_aligned_ip_table<F>(mut fetch: F) -> Option<Vec<u32>>
where
    F: FnMut(*mut std::ffi::c_void, *mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    let mut size = 0u32;
    let first = fetch(std::ptr::null_mut(), &mut size);
    if size == 0 || (first != 0 && first != ERROR_INSUFFICIENT_BUFFER) {
        return None;
    }

    for _ in 0..4 {
        let words = (size as usize).div_ceil(4) + 16;
        let mut buf = vec![0u32; words];
        let mut cap_bytes = (buf.len() * 4) as u32;
        let rc = fetch(buf.as_mut_ptr() as *mut _, &mut cap_bytes);
        if rc == 0 {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        size = cap_bytes.max(size.saturating_mul(2));
    }
    None
}

#[cfg(windows)]
fn collect_os_socket_owners() -> Vec<OsSocketEntry> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSED,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_TIME_WAIT,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const _: () = assert!(std::mem::align_of::<MIB_TCPTABLE_OWNER_PID>() <= 4);
    const _: () = assert!(std::mem::align_of::<MIB_TCP6TABLE_OWNER_PID>() <= 4);
    const _: () = assert!(std::mem::align_of::<MIB_UDPTABLE_OWNER_PID>() <= 4);
    const _: () = assert!(std::mem::align_of::<MIB_UDP6TABLE_OWNER_PID>() <= 4);

    let mut out = Vec::with_capacity(512);
    let port_be = |raw: u32| u16::from_be((raw & 0xFFFF) as u16);
    let ignore_tcp_state = |state: u32| {
        state == MIB_TCP_STATE_CLOSED as u32
            || state == MIB_TCP_STATE_TIME_WAIT as u32
            || state == MIB_TCP_STATE_DELETE_TCB as u32
    };

    if let Some(buf) = query_aligned_ip_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        let buf_bytes = buf.len() * 4;
        if buf_bytes >= std::mem::size_of::<u32>() {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows =
                    buf_bytes.saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                for r in rows {
                    if ignore_tcp_state(r.dwState) {
                        continue;
                    }
                    let is_listener = r.dwState == MIB_TCP_STATE_LISTEN as u32;
                    out.push(OsSocketEntry {
                        protocol: Protocol::Tcp,
                        local_ip: IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                        local_port: port_be(r.dwLocalPort),
                        remote_ip: if is_listener {
                            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                        } else {
                            IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()))
                        },
                        remote_port: if is_listener { 0 } else { port_be(r.dwRemotePort) },
                        pid: r.dwOwningPid,
                        is_listener,
                    });
                }
            }
        }
    }

    if let Some(buf) = query_aligned_ip_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        let buf_bytes = buf.len() * 4;
        if buf_bytes >= std::mem::size_of::<u32>() {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows =
                    buf_bytes.saturating_sub(4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                for r in rows {
                    if ignore_tcp_state(r.dwState) {
                        continue;
                    }
                    let is_listener = r.dwState == MIB_TCP_STATE_LISTEN as u32;
                    out.push(OsSocketEntry {
                        protocol: Protocol::Tcp,
                        local_ip: normalize_ip(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr))),
                        local_port: port_be(r.dwLocalPort),
                        remote_ip: if is_listener {
                            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                        } else {
                            normalize_ip(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)))
                        },
                        remote_port: if is_listener { 0 } else { port_be(r.dwRemotePort) },
                        pid: r.dwOwningPid,
                        is_listener,
                    });
                }
            }
        }
    }

    if let Some(buf) = query_aligned_ip_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    }) {
        let buf_bytes = buf.len() * 4;
        if buf_bytes >= std::mem::size_of::<u32>() {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows =
                    buf_bytes.saturating_sub(4) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                for r in rows {
                    out.push(OsSocketEntry {
                        protocol: Protocol::Udp,
                        local_ip: IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                        local_port: port_be(r.dwLocalPort),
                        remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        remote_port: 0,
                        pid: r.dwOwningPid,
                        is_listener: true,
                    });
                }
            }
        }
    }

    if let Some(buf) = query_aligned_ip_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    }) {
        let buf_bytes = buf.len() * 4;
        if buf_bytes >= std::mem::size_of::<u32>() {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows =
                    buf_bytes.saturating_sub(4) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                for r in rows {
                    out.push(OsSocketEntry {
                        protocol: Protocol::Udp,
                        local_ip: normalize_ip(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr))),
                        local_port: port_be(r.dwLocalPort),
                        remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                        remote_port: 0,
                        pid: r.dwOwningPid,
                        is_listener: true,
                    });
                }
            }
        }
    }

    out
}

#[cfg(not(windows))]
fn collect_os_socket_owners() -> Vec<OsSocketEntry> {
    Vec::new()
}
