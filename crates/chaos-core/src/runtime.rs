use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::compiler::CompiledPipeline;
use crate::evaluator::{
    evaluate_packet, flush_expired_reorders, Emission, EvalOutcome, PipelineState,
};
use crate::model::{
    CaptureMode, Direction, EngineConfig, EngineStats, InterceptDecision, InterceptedPacket,
    NodeGraph, PacketRecord, Protocol,
};
use crate::packet::{
    build_synthetic_ipv4_packet, encode_hex, parse_hex_bytes, recalculate_checksums, ParsedPacket,
};
use crate::pid_tracker::{
    is_process_elevated, resolve_target_pids, PidTracker, SocketEvent, SocketEventKind,
};
use crate::windivert::{
    windivert_addr_to_ip, WinDivertAddress, WinDivertHandle, WinDivertLib,
    WINDIVERT_EVENT_SOCKET_ACCEPT, WINDIVERT_EVENT_SOCKET_BIND, WINDIVERT_EVENT_SOCKET_CLOSE,
    WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_EVENT_SOCKET_LISTEN, WINDIVERT_FLAG_RECV_ONLY,
    WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_SOCKET,
};

#[derive(Clone)]
struct PacketMeta {
    addr: Option<WinDivertAddress>,
    pid: u32,
}

struct ScheduledSend {
    due: Instant,
    seq: u64,
    raw: Vec<u8>,
    meta: PacketMeta,
}

impl PartialEq for ScheduledSend {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}
impl Eq for ScheduledSend {}
impl PartialOrd for ScheduledSend {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ScheduledSend {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.due.cmp(&other.due).then_with(|| self.seq.cmp(&other.seq))
    }
}

struct HeldPacket {
    info: InterceptedPacket,
    raw: Vec<u8>,
    meta: PacketMeta,
}

struct Counters {
    seen: AtomicU64,
    passed: AtomicU64,
    dropped: AtomicU64,
    delayed: AtomicU64,
    duplicated: AtomicU64,
    tampered: AtomicU64,
    reset: AtomicU64,
    intercepted: AtomicU64,
    delay_sum_ms: AtomicU64,
    delay_samples: AtomicU64,
    recent_window_count: AtomicU64,
    pps: AtomicU64,
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            seen: AtomicU64::new(0),
            passed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            delayed: AtomicU64::new(0),
            duplicated: AtomicU64::new(0),
            tampered: AtomicU64::new(0),
            reset: AtomicU64::new(0),
            intercepted: AtomicU64::new(0),
            delay_sum_ms: AtomicU64::new(0),
            delay_samples: AtomicU64::new(0),
            recent_window_count: AtomicU64::new(0),
            pps: AtomicU64::new(0),
        }
    }
}

struct SharedState {
    running: AtomicBool,
    pipeline: ArcSwap<CompiledPipeline>,
    pipeline_state: Mutex<PipelineState<PacketMeta>>,
    has_pending_reorder: AtomicBool,
    target_pids: RwLock<HashSet<u32>>,
    target_pid: RwLock<Option<u32>>,
    target_name: RwLock<Option<String>>,
    include_children: AtomicBool,
    mode: RwLock<CaptureMode>,
    last_error: RwLock<Option<String>>,
    counters: Counters,
    next_packet_id: AtomicU64,
    intercept_revision: AtomicU64,
    log_ring: Mutex<VecDeque<PacketRecord>>,
    intercept_queue: Mutex<HashMap<u64, HeldPacket>>,
    delay_queue: Mutex<BinaryHeap<Reverse<ScheduledSend>>>,
    delay_cv: Condvar,
    stop_mu: Mutex<()>,
    stop_cv: Condvar,
    net_handle: RwLock<Option<Arc<WinDivertHandle>>>,
    sock_handle: RwLock<Option<Arc<WinDivertHandle>>>,
    pid_tracker: RwLock<Option<Arc<PidTracker>>>,
    windivert_available: AtomicBool,
    is_elevated: bool,
}

impl SharedState {
    fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            pipeline: ArcSwap::from_pointee(CompiledPipeline::default()),
            pipeline_state: Mutex::new(PipelineState::default()),
            has_pending_reorder: AtomicBool::new(false),
            target_pids: RwLock::new(HashSet::new()),
            target_pid: RwLock::new(None),
            target_name: RwLock::new(None),
            include_children: AtomicBool::new(true),
            mode: RwLock::new(CaptureMode::Simulation),
            last_error: RwLock::new(None),
            counters: Counters::default(),
            next_packet_id: AtomicU64::new(1),
            intercept_revision: AtomicU64::new(1),
            log_ring: Mutex::new(VecDeque::with_capacity(512)),
            intercept_queue: Mutex::new(HashMap::new()),
            delay_queue: Mutex::new(BinaryHeap::new()),
            delay_cv: Condvar::new(),
            stop_mu: Mutex::new(()),
            stop_cv: Condvar::new(),
            net_handle: RwLock::new(None),
            sock_handle: RwLock::new(None),
            pid_tracker: RwLock::new(None),
            windivert_available: AtomicBool::new(WinDivertLib::is_available()),
            is_elevated: is_process_elevated(),
        }
    }

    fn reset_counters(&self) {
        self.counters.seen.store(0, Ordering::Relaxed);
        self.counters.passed.store(0, Ordering::Relaxed);
        self.counters.dropped.store(0, Ordering::Relaxed);
        self.counters.delayed.store(0, Ordering::Relaxed);
        self.counters.duplicated.store(0, Ordering::Relaxed);
        self.counters.tampered.store(0, Ordering::Relaxed);
        self.counters.reset.store(0, Ordering::Relaxed);
        self.counters.intercepted.store(0, Ordering::Relaxed);
        self.counters.delay_sum_ms.store(0, Ordering::Relaxed);
        self.counters.delay_samples.store(0, Ordering::Relaxed);
        self.counters.recent_window_count.store(0, Ordering::Relaxed);
        self.counters.pps.store(0, Ordering::Relaxed);
    }

    fn clear_queues_for_fresh_session(&self) {
        if let Ok(mut ps) = self.pipeline_state.lock() {
            ps.clear();
        }
        self.has_pending_reorder.store(false, Ordering::Release);
        if let Ok(mut held) = self.intercept_queue.lock() {
            if !held.is_empty() {
                held.clear();
                self.intercept_revision.fetch_add(1, Ordering::AcqRel);
            }
        }
        if let Ok(mut heap) = self.delay_queue.lock() {
            heap.clear();
        }
        if let Ok(mut logs) = self.log_ring.lock() {
            logs.clear();
        }
    }

    fn push_log(&self, rec: PacketRecord) {
        if let Ok(mut q) = self.log_ring.lock() {
            if q.len() >= 400 {
                q.pop_front();
            }
            q.push_back(rec);
        }
    }

    fn send_packet_now(&self, mut raw: Vec<u8>, mut meta: PacketMeta) -> Result<(), String> {
        if let Some(mut addr) = meta.addr.take() {
            if let Ok(guard) = self.net_handle.read() {
                if let Some(handle) = guard.as_ref() {
                    handle.calc_checksums(&mut raw, &mut addr);
                    handle
                        .send(&raw, &addr)
                        .map_err(|e| format!("WinDivertSend failed: {e}"))?;
                }
            }
        }
        Ok(())
    }

    fn schedule_send(&self, raw: Vec<u8>, meta: PacketMeta, delay_ms: u32) {
        if delay_ms == 0 {
            let _ = self.send_packet_now(raw, meta);
            return;
        }
        let seq = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let due = Instant::now() + Duration::from_millis(delay_ms as u64);
        if let Ok(mut heap) = self.delay_queue.lock() {
            heap.push(Reverse(ScheduledSend { due, seq, raw, meta }));
            self.delay_cv.notify_one();
        }
    }

    fn flush_all_held_fail_open(&self) {
        {
            let mut ps = self
                .pipeline_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let reordered = ps.drain_reorder_buffers();
            self.has_pending_reorder.store(false, Ordering::Release);
            drop(ps);
            for item in reordered {
                let _ = self.send_packet_now(item.raw, item.meta);
            }
        }
        let held_items: Vec<HeldPacket> = {
            let mut held = self
                .intercept_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if held.is_empty() {
                Vec::new()
            } else {
                self.intercept_revision.fetch_add(1, Ordering::AcqRel);
                held.drain().map(|(_, v)| v).collect()
            }
        };
        for item in held_items {
            let _ = self.send_packet_now(item.raw, item.meta);
        }

        let delayed_items: Vec<ScheduledSend> = {
            let mut heap = self
                .delay_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut v = Vec::with_capacity(heap.len());
            while let Some(Reverse(item)) = heap.pop() {
                v.push(item);
            }
            v
        };
        for item in delayed_items {
            let _ = self.send_packet_now(item.raw, item.meta);
        }
    }

    fn wake_all_waiters(&self) {
        self.delay_cv.notify_all();
        self.stop_cv.notify_all();
        if let Ok(guard) = self.pid_tracker.read() {
            if let Some(tracker) = guard.as_ref() {
                tracker.notify_stop();
            }
        }
    }
}

pub struct ChaosEngine {
    shared: Arc<SharedState>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    lifecycle_mu: Mutex<()>,
}

impl Default for ChaosEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ChaosEngine {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(SharedState::new()),
            workers: Mutex::new(Vec::new()),
            lifecycle_mu: Mutex::new(()),
        }
    }

    pub fn intercept_revision(&self) -> u64 {
        self.shared.intercept_revision.load(Ordering::Acquire)
    }

    pub fn update_graph(&self, graph: &NodeGraph) -> Result<(), String> {
        let compiled = CompiledPipeline::compile(graph)?;
        self.shared.pipeline.store(Arc::new(compiled));
        Ok(())
    }

    pub fn start(&self, config: EngineConfig) -> Result<(), String> {
        let _lifecycle = self
            .lifecycle_mu
            .lock()
            .map_err(|_| "Engine lifecycle lock poisoned".to_string())?;
        self.stop_locked();

        let compiled = CompiledPipeline::compile(&config.graph)?;
        self.shared.pipeline.store(Arc::new(compiled));
        self.shared.reset_counters();
        self.shared.clear_queues_for_fresh_session();
        if let Ok(mut e) = self.shared.last_error.write() {
            *e = None;
        }
        if let Ok(mut m) = self.shared.mode.write() {
            *m = config.mode;
        }
        if let Ok(mut tp) = self.shared.target_pid.write() {
            *tp = config.target_pid;
        }
        if let Ok(mut tn) = self.shared.target_name.write() {
            *tn = config.target_name.clone();
        }
        self.shared
            .include_children
            .store(config.include_children, Ordering::Relaxed);

        let pids: HashSet<u32> = match config.target_pid {
            Some(pid) => resolve_target_pids(pid, config.include_children)
                .into_iter()
                .collect(),
            None => HashSet::new(),
        };
        if let Ok(mut set) = self.shared.target_pids.write() {
            *set = pids;
        }

        let spawn_result: Result<(), String> = if config.mode == CaptureMode::LiveWinDivert {
            let lib = match WinDivertLib::load() {
                Ok(lib) => {
                    self.shared.windivert_available.store(true, Ordering::Relaxed);
                    lib
                }
                Err(e) => {
                    self.shared.windivert_available.store(false, Ordering::Relaxed);
                    return Err(e);
                }
            };
            let net = Arc::new(lib.open(
                "ip or ipv6",
                WINDIVERT_LAYER_NETWORK,
                0,
                0,
            )?);
            let sock = Arc::new(lib.open(
                "true",
                WINDIVERT_LAYER_SOCKET,
                0,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )?);
            let tracker = Arc::new(PidTracker::new());

            if let Ok(mut g) = self.shared.net_handle.write() {
                *g = Some(Arc::clone(&net));
            }
            if let Ok(mut g) = self.shared.sock_handle.write() {
                *g = Some(Arc::clone(&sock));
            }
            if let Ok(mut g) = self.shared.pid_tracker.write() {
                *g = Some(Arc::clone(&tracker));
            }

            self.shared.running.store(true, Ordering::SeqCst);

            (|| -> Result<(), String> {
                let s_sched = Arc::clone(&self.shared);
                let sched_thread = thread::Builder::new()
                    .name("chaos-scheduler".into())
                    .spawn(move || run_scheduler_loop(s_sched))
                    .map_err(|e| format!("Failed to spawn scheduler: {e}"))?;
                self.push_worker(sched_thread);

                let s_pps = Arc::clone(&self.shared);
                let pps_thread = thread::Builder::new()
                    .name("chaos-pps".into())
                    .spawn(move || run_pps_loop(s_pps))
                    .map_err(|e| format!("Failed to spawn telemetry loop: {e}"))?;
                self.push_worker(pps_thread);

                let s_refresh = Arc::clone(&self.shared);
                let t_refresh = Arc::clone(&tracker);
                let refresh_thread = thread::Builder::new()
                    .name("chaos-pid-refresh".into())
                    .spawn(move || t_refresh.run_background_refresh_loop(&s_refresh.running))
                    .map_err(|e| format!("Failed to spawn PID refresher: {e}"))?;
                self.push_worker(refresh_thread);

                let s_sock = Arc::clone(&self.shared);
                let t_sock = Arc::clone(&tracker);
                let sock_thread = thread::Builder::new()
                    .name("chaos-socket-tracker".into())
                    .spawn(move || run_socket_tracker_loop(s_sock, sock, t_sock))
                    .map_err(|e| format!("Failed to spawn socket tracker: {e}"))?;
                self.push_worker(sock_thread);

                let s_net = Arc::clone(&self.shared);
                let t_net = Arc::clone(&tracker);
                let net_thread = thread::Builder::new()
                    .name("chaos-capture".into())
                    .spawn(move || run_windivert_capture_loop(s_net, net, t_net))
                    .map_err(|e| format!("Failed to spawn capture thread: {e}"))?;
                self.push_worker(net_thread);

                Ok(())
            })()
        } else {
            self.shared.running.store(true, Ordering::SeqCst);

            (|| -> Result<(), String> {
                let s_sched = Arc::clone(&self.shared);
                let sched_thread = thread::Builder::new()
                    .name("chaos-scheduler".into())
                    .spawn(move || run_scheduler_loop(s_sched))
                    .map_err(|e| format!("Failed to spawn scheduler: {e}"))?;
                self.push_worker(sched_thread);

                let s_pps = Arc::clone(&self.shared);
                let pps_thread = thread::Builder::new()
                    .name("chaos-pps".into())
                    .spawn(move || run_pps_loop(s_pps))
                    .map_err(|e| format!("Failed to spawn telemetry loop: {e}"))?;
                self.push_worker(pps_thread);

                let s_sim = Arc::clone(&self.shared);
                let sim_thread = thread::Builder::new()
                    .name("chaos-simulator".into())
                    .spawn(move || run_simulation_loop(s_sim))
                    .map_err(|e| format!("Failed to spawn simulator: {e}"))?;
                self.push_worker(sim_thread);

                Ok(())
            })()
        };

        if let Err(err) = spawn_result {
            self.stop_locked();
            return Err(err);
        }

        Ok(())
    }

    fn push_worker(&self, handle: JoinHandle<()>) {
        if let Ok(mut w) = self.workers.lock() {
            w.push(handle);
        }
    }

    pub fn stop(&self) {
        let _lifecycle = self.lifecycle_mu.lock();
        self.stop_locked();
    }

    fn stop_locked(&self) {
        self.shared.running.store(false, Ordering::SeqCst);

        if let Ok(guard) = self.shared.net_handle.read() {
            if let Some(h) = guard.as_ref() {
                h.shutdown_recv();
            }
        }
        if let Ok(guard) = self.shared.sock_handle.read() {
            if let Some(h) = guard.as_ref() {
                h.shutdown();
            }
        }

        self.shared.wake_all_waiters();
        if let Ok(mut workers) = self.workers.lock() {
            for handle in workers.drain(..) {
                let _ = handle.join();
            }
        }

        self.shared.flush_all_held_fail_open();

        if let Ok(guard) = self.shared.net_handle.read() {
            if let Some(h) = guard.as_ref() {
                h.shutdown();
            }
        }
        if let Ok(mut g) = self.shared.net_handle.write() {
            *g = None;
        }
        if let Ok(mut g) = self.shared.sock_handle.write() {
            *g = None;
        }
        if let Ok(mut g) = self.shared.pid_tracker.write() {
            *g = None;
        }
    }

    pub fn resolve_intercept(&self, packet_id: u64, decision: InterceptDecision) -> Result<(), String> {
        match decision {
            InterceptDecision::Drop => {
                let mut q = self
                    .shared
                    .intercept_queue
                    .lock()
                    .map_err(|_| "Intercept queue lock poisoned")?;
                q.remove(&packet_id)
                    .ok_or_else(|| format!("Intercepted packet #{packet_id} no longer queued"))?;
                self.shared.intercept_revision.fetch_add(1, Ordering::AcqRel);
                drop(q);
                self.shared.counters.dropped.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            InterceptDecision::Forward { edited_payload_hex } => {
                let parsed_payload = match edited_payload_hex {
                    Some(ref hex) => Some(parse_hex_bytes(hex)?),
                    None => None,
                };

                let (held, new_raw, tampered) = {
                    let mut q = self
                        .shared
                        .intercept_queue
                        .lock()
                        .map_err(|_| "Intercept queue lock poisoned")?;
                    let existing = q.get(&packet_id).ok_or_else(|| {
                        format!("Intercepted packet #{packet_id} no longer queued")
                    })?;

                    let mut raw = existing.raw.clone();
                    let mut tampered = false;
                    if let Some(new_payload) = parsed_payload {
                        let offset = existing.info.payload_offset.min(raw.len());
                        if existing.info.protocol == Protocol::Tcp {
                            let existing_len = raw.len().saturating_sub(offset);
                            if new_payload.len() != existing_len {
                                return Err(format!(
                                    "TCP manual edit must keep payload length ({existing_len} bytes) to avoid breaking SEQ/ACK stream state"
                                ));
                            }
                            if &raw[offset..] != new_payload.as_slice() {
                                raw[offset..].copy_from_slice(&new_payload);
                                tampered = true;
                            }
                        } else {
                            if offset.saturating_add(new_payload.len()) > u16::MAX as usize {
                                return Err(format!(
                                    "Edited packet exceeds maximum IP datagram size ({} bytes)",
                                    u16::MAX
                                ));
                            }
                            if &raw[offset..] != new_payload.as_slice() {
                                raw.truncate(offset);
                                raw.extend_from_slice(&new_payload);
                                tampered = true;
                            }
                        }
                        if tampered {
                            recalculate_checksums(&mut raw);
                        }
                    }

                    let held = q.remove(&packet_id).unwrap();
                    self.shared.intercept_revision.fetch_add(1, Ordering::AcqRel);
                    (held, raw, tampered)
                };

                if let Err(send_err) = self.shared.send_packet_now(new_raw, held.meta.clone()) {
                    if self.shared.running.load(Ordering::Acquire) {
                        if let Ok(mut q) = self.shared.intercept_queue.lock() {
                            q.insert(packet_id, held);
                            self.shared.intercept_revision.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    return Err(send_err);
                }

                if tampered {
                    self.shared.counters.tampered.fetch_add(1, Ordering::Relaxed);
                }
                self.shared.counters.passed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    pub fn drain_packet_logs(&self) -> Vec<PacketRecord> {
        if let Ok(mut q) = self.shared.log_ring.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn list_intercepted(&self) -> Vec<InterceptedPacket> {
        if let Ok(q) = self.shared.intercept_queue.lock() {
            let mut items: Vec<InterceptedPacket> = q.values().map(|h| h.info.clone()).collect();
            items.sort_by_key(|p| p.id);
            items
        } else {
            Vec::new()
        }
    }

    pub fn stats(&self) -> EngineStats {
        let samples = self.shared.counters.delay_samples.load(Ordering::Relaxed);
        let avg_delay_ms = if samples > 0 {
            (self.shared.counters.delay_sum_ms.load(Ordering::Relaxed) as f64) / (samples as f64)
        } else {
            0.0
        };
        let active_pids = self
            .shared
            .target_pids
            .read()
            .map(|s| {
                let mut v: Vec<u32> = s.iter().copied().collect();
                v.sort_unstable();
                v
            })
            .unwrap_or_default();
        let intercept_queue_len = self
            .shared
            .intercept_queue
            .lock()
            .map(|q| q.len())
            .unwrap_or(0);

        EngineStats {
            running: self.shared.running.load(Ordering::Relaxed),
            mode: self
                .shared
                .mode
                .read()
                .map(|m| *m)
                .unwrap_or(CaptureMode::Simulation),
            target_pid: self.shared.target_pid.read().ok().and_then(|v| *v),
            target_name: self.shared.target_name.read().ok().and_then(|v| v.clone()),
            include_children: self.shared.include_children.load(Ordering::Relaxed),
            active_pids,
            packets_seen: self.shared.counters.seen.load(Ordering::Relaxed),
            packets_passed: self.shared.counters.passed.load(Ordering::Relaxed),
            packets_dropped: self.shared.counters.dropped.load(Ordering::Relaxed),
            packets_delayed: self.shared.counters.delayed.load(Ordering::Relaxed),
            packets_duplicated: self.shared.counters.duplicated.load(Ordering::Relaxed),
            packets_tampered: self.shared.counters.tampered.load(Ordering::Relaxed),
            packets_reset: self.shared.counters.reset.load(Ordering::Relaxed),
            packets_intercepted: self.shared.counters.intercepted.load(Ordering::Relaxed),
            intercept_queue_len,
            pps: self.shared.counters.pps.load(Ordering::Relaxed),
            avg_delay_ms,
            windivert_available: self.shared.windivert_available.load(Ordering::Relaxed),
            is_elevated: self.shared.is_elevated,
            last_error: self.shared.last_error.read().ok().and_then(|e| e.clone()),
        }
    }
}

impl Drop for ChaosEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn wait_interruptible(shared: &SharedState, dur: Duration) -> bool {
    let guard = match shared.stop_mu.lock() {
        Ok(g) => g,
        Err(_) => return false,
    };
    if !shared.running.load(Ordering::Relaxed) {
        return false;
    }
    let _ = shared.stop_cv.wait_timeout(guard, dur);
    shared.running.load(Ordering::Relaxed)
}

fn run_pps_loop(shared: Arc<SharedState>) {
    let mut last_pid_refresh = Instant::now();
    while wait_interruptible(&shared, Duration::from_millis(500)) {
        let count = shared
            .counters
            .recent_window_count
            .swap(0, Ordering::Relaxed);
        shared.counters.pps.store(count * 2, Ordering::Relaxed);

        if shared.include_children.load(Ordering::Relaxed)
            && last_pid_refresh.elapsed() >= Duration::from_secs(2)
        {
            last_pid_refresh = Instant::now();
            if let Some(root_pid) = shared.target_pid.read().ok().and_then(|v| *v) {
                let updated: HashSet<u32> = resolve_target_pids(root_pid, true).into_iter().collect();
                if let Ok(mut set) = shared.target_pids.write() {
                    *set = updated;
                }
            }
        }
    }
}

fn run_scheduler_loop(shared: Arc<SharedState>) {
    let mut rng = StdRng::from_entropy();
    while shared.running.load(Ordering::Relaxed) {
        let mut next_reorder_due: Option<Instant> = None;
        if shared.has_pending_reorder.load(Ordering::Acquire) {
            let now = Instant::now();
            let flushed = if let Ok(mut ps) = shared.pipeline_state.lock() {
                if let Some(deadline) = ps.next_reorder_deadline() {
                    if deadline <= now {
                        let pipeline = shared.pipeline.load();
                        let items = flush_expired_reorders(&pipeline, &mut ps, &mut rng, now);
                        shared
                            .has_pending_reorder
                            .store(ps.has_pending_reorders(), Ordering::Release);
                        next_reorder_due = ps.next_reorder_deadline();
                        items
                    } else {
                        next_reorder_due = Some(deadline);
                        Vec::new()
                    }
                } else {
                    shared.has_pending_reorder.store(false, Ordering::Release);
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            for item in flushed {
                let pkt_id = shared.next_packet_id.fetch_add(1, Ordering::Relaxed);
                let ts = now_ms();
                dispatch_eval_outcome(
                    &shared,
                    pkt_id,
                    ts,
                    item.meta.pid,
                    item.direction,
                    &item.parsed,
                    item.outcome,
                );
            }
        }

        let mut guard = match shared.delay_queue.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        let now = Instant::now();
        while let Some(Reverse(top)) = guard.peek() {
            if top.due <= now {
                let Reverse(item) = guard.pop().unwrap();
                drop(guard);
                let _ = shared.send_packet_now(item.raw, item.meta);
                guard = match shared.delay_queue.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
            } else {
                break;
            }
        }
        if !shared.running.load(Ordering::Relaxed) {
            break;
        }

        let mut wait = Duration::from_millis(100);
        if let Some(Reverse(next)) = guard.peek() {
            wait = wait.min(next.due.saturating_duration_since(Instant::now()));
        }
        if let Some(due) = next_reorder_due {
            wait = wait.min(due.saturating_duration_since(Instant::now()));
        }
        let _ = shared
            .delay_cv
            .wait_timeout(guard, wait.min(Duration::from_millis(50)));
    }
}

fn run_socket_tracker_loop(
    shared: Arc<SharedState>,
    sock: Arc<WinDivertHandle>,
    tracker: Arc<PidTracker>,
) {
    while shared.running.load(Ordering::Relaxed) {
        match sock.recv_event_only() {
            Ok(addr) => {
                let s = addr.socket_data();
                let proto = match s.protocol {
                    6 => Protocol::Tcp,
                    17 => Protocol::Udp,
                    _ => Protocol::Any,
                };
                let kind = match addr.event() {
                    WINDIVERT_EVENT_SOCKET_BIND => SocketEventKind::Bind,
                    WINDIVERT_EVENT_SOCKET_LISTEN => SocketEventKind::Listen,
                    WINDIVERT_EVENT_SOCKET_CONNECT | WINDIVERT_EVENT_SOCKET_ACCEPT => {
                        SocketEventKind::ConnectOrAccept
                    }
                    WINDIVERT_EVENT_SOCKET_CLOSE => SocketEventKind::Close,
                    _ => continue,
                };
                let is_ipv6 = addr.is_ipv6();
                tracker.record_socket_event(SocketEvent {
                    protocol: proto,
                    local_ip: windivert_addr_to_ip(s.local_addr, is_ipv6),
                    local_port: s.local_port,
                    remote_ip: windivert_addr_to_ip(s.remote_addr, is_ipv6),
                    remote_port: s.remote_port,
                    pid: s.process_id,
                    kind,
                });
            }
            Err(_) => {
                if !shared.running.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

struct CaptureFailOpenGuard {
    shared: Arc<SharedState>,
    net: Arc<WinDivertHandle>,
    tracker: Arc<PidTracker>,
}

impl Drop for CaptureFailOpenGuard {
    fn drop(&mut self) {
        if thread::panicking() {
            if let Ok(mut err) = self.shared.last_error.write() {
                *err = Some("Capture thread panicked — fail-open engaged".to_string());
            }
        }

        self.net.shutdown_recv();

        let was_running = self.shared.running.swap(false, Ordering::SeqCst);
        if was_running {
            if let Ok(guard) = self.shared.sock_handle.read() {
                if let Some(h) = guard.as_ref() {
                    h.shutdown();
                }
            }
            self.tracker.notify_stop();
            self.shared.wake_all_waiters();
            self.shared.flush_all_held_fail_open();
            self.net.shutdown();
            if let Ok(mut g) = self.shared.net_handle.write() {
                *g = None;
            }
            if let Ok(mut g) = self.shared.sock_handle.write() {
                *g = None;
            }
            if let Ok(mut g) = self.shared.pid_tracker.write() {
                *g = None;
            }
        } else {
            let mut ps = self
                .shared
                .pipeline_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let reordered = ps.drain_reorder_buffers();
            self.shared
                .has_pending_reorder
                .store(false, Ordering::Release);
            drop(ps);
            for item in reordered {
                let _ = self.shared.send_packet_now(item.raw, item.meta);
            }
        }
    }
}

fn run_windivert_capture_loop(
    shared: Arc<SharedState>,
    net: Arc<WinDivertHandle>,
    tracker: Arc<PidTracker>,
) {
    let _guard = CaptureFailOpenGuard {
        shared: Arc::clone(&shared),
        net: Arc::clone(&net),
        tracker: Arc::clone(&tracker),
    };

    let mut buf = vec![0u8; 65535];
    let mut rng = StdRng::from_entropy();
    let self_pid = std::process::id();

    while shared.running.load(Ordering::Relaxed) {
        let (len, addr) = match net.recv(&mut buf) {
            Ok(res) => res,
            Err(e) => {
                if shared.running.load(Ordering::Relaxed) {
                    if let Ok(mut err) = shared.last_error.write() {
                        *err = Some(format!("WinDivertRecv error: {e}"));
                    }
                }
                break;
            }
        };

        let raw = buf[..len].to_vec();
        let mut meta = PacketMeta {
            addr: Some(addr),
            pid: 0,
        };
        let direction = if addr.is_outbound() {
            Direction::Outbound
        } else {
            Direction::Inbound
        };

        let Some(parsed) = ParsedPacket::parse(&raw) else {
            let _ = shared.send_packet_now(raw, meta);
            continue;
        };

        let target_is_filtered = shared
            .target_pid
            .read()
            .ok()
            .and_then(|v| *v)
            .is_some();

        if !target_is_filtered && addr.is_loopback() {
            let _ = shared.send_packet_now(raw, meta);
            continue;
        }

        let owner_pid = tracker.resolve_packet_pid(&parsed, direction).unwrap_or(0);
        meta.pid = owner_pid;

        if !target_is_filtered && owner_pid == self_pid {
            let _ = shared.send_packet_now(raw, meta);
            continue;
        }

        if target_is_filtered {
            let matches_target = shared
                .target_pids
                .read()
                .map(|s| s.contains(&owner_pid))
                .unwrap_or(false);
            if !matches_target {
                let _ = shared.send_packet_now(raw, meta);
                continue;
            }
        }

        process_matched_packet(&shared, &mut rng, owner_pid, direction, &parsed, raw, meta);
    }
}

fn run_simulation_loop(shared: Arc<SharedState>) {
    let mut rng = StdRng::from_entropy();
    let mut seq: u32 = 0;

    let sample_payloads: &[(&str, Protocol, u16, &[u8])] = &[
        ("UDP game tick", Protocol::Udp, 7777, b"TICK\x1A\x2B\x00\x01pos=142.8,64.2,18.9;vel=3.4,0.0,1.2;hp=100;ammo=28;state=ALIVE;crc=99F2;pad=00000000000000000000000000000000"),
        ("UDP voice/sync", Protocol::Udp, 27015, b"SYNC\x1A\x2Bframe=4491;entity=player_01;flags=0x04;inputs=WASD;ack=88210;extra_payload_bytes_for_length_filter_testing_123456"),
        ("TCP auth req", Protocol::Tcp, 443, b"POST /v2/session/AUTH HTTP/1.1\r\nHost: api.example.local\r\nX-Client: ChaosWire-Sim\r\nContent-Length: 32\r\n\r\n{\"token\":\"demo_4829_auth_key\"}"),
        ("TCP state sync", Protocol::Tcp, 8080, b"FRAME{\"seq\":1042,\"region\":\"eu-west\",\"payload\":\"\x1A\x2Bheartbeat_ok_001122334455\"}"),
        ("UDP small ping", Protocol::Udp, 7777, b"PING\x00\x01\x02\x03"),
    ];

    while wait_interruptible(&shared, Duration::from_millis(rng.gen_range(90..=220))) {
        seq = seq.wrapping_add(1);
        let (_, proto, dst_port, base_payload) = sample_payloads[(seq as usize) % sample_payloads.len()];
        let is_out = rng.gen_bool(0.75);
        let direction = if is_out {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        let mut payload = base_payload.to_vec();
        payload.extend_from_slice(&seq.to_be_bytes());

        let (src_ip, src_port, dst_ip, dst_port_final) = if is_out {
            ([192, 168, 1, 42], 51000 + (seq % 200) as u16, [203, 0, 113, 18], dst_port)
        } else {
            ([203, 0, 113, 18], dst_port, [192, 168, 1, 42], 51000 + (seq % 200) as u16)
        };

        let raw = build_synthetic_ipv4_packet(proto, src_ip, src_port, dst_ip, dst_port_final, &payload);
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let pid = shared.target_pid.read().ok().and_then(|v| *v).unwrap_or(4242);

        process_matched_packet(
            &shared,
            &mut rng,
            pid,
            direction,
            &parsed,
            raw,
            PacketMeta { addr: None, pid },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn process_matched_packet<R: Rng>(
    shared: &Arc<SharedState>,
    rng: &mut R,
    pid: u32,
    direction: Direction,
    parsed: &ParsedPacket,
    raw: Vec<u8>,
    meta: PacketMeta,
) {
    shared.counters.seen.fetch_add(1, Ordering::Relaxed);
    shared
        .counters
        .recent_window_count
        .fetch_add(1, Ordering::Relaxed);

    let pipeline = shared.pipeline.load();

    let (outcome, pending_reorder) = match shared.pipeline_state.lock() {
        Ok(mut ps) => {
            let outcome = evaluate_packet(&pipeline, &mut ps, rng, direction, parsed, raw, meta);
            let pending = ps.has_pending_reorders();
            shared.has_pending_reorder.store(pending, Ordering::Release);
            (outcome, pending)
        }
        Err(_) => {
            let _ = shared.send_packet_now(raw, meta);
            return;
        }
    };

    if pending_reorder {
        shared.delay_cv.notify_one();
    }

    let ts = now_ms();
    if outcome.stashed {
        for item in outcome.flushed {
            let pkt_id = shared.next_packet_id.fetch_add(1, Ordering::Relaxed);
            dispatch_eval_outcome(
                shared,
                pkt_id,
                ts,
                item.meta.pid,
                item.direction,
                &item.parsed,
                item.outcome,
            );
        }
    } else {
        let pkt_id = shared.next_packet_id.fetch_add(1, Ordering::Relaxed);
        dispatch_eval_outcome(shared, pkt_id, ts, pid, direction, parsed, outcome);
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_eval_outcome(
    shared: &Arc<SharedState>,
    pkt_id: u64,
    ts: u64,
    pid: u32,
    direction: Direction,
    parsed: &ParsedPacket,
    outcome: EvalOutcome<PacketMeta>,
) {
    let effective_delay_ms = if outcome.dropped || outcome.reset || outcome.intercepted {
        0
    } else {
        outcome.delay_ms
    };

    if outcome.dropped {
        shared.counters.dropped.fetch_add(1, Ordering::Relaxed);
    }
    if effective_delay_ms > 0 {
        shared.counters.delayed.fetch_add(1, Ordering::Relaxed);
        shared
            .counters
            .delay_sum_ms
            .fetch_add(effective_delay_ms as u64, Ordering::Relaxed);
        shared
            .counters
            .delay_samples
            .fetch_add(1, Ordering::Relaxed);
    }
    if outcome.duplicated > 0 {
        shared
            .counters
            .duplicated
            .fetch_add(outcome.duplicated as u64, Ordering::Relaxed);
    }
    if outcome.tampered {
        shared.counters.tampered.fetch_add(1, Ordering::Relaxed);
    }
    if outcome.reset {
        shared.counters.reset.fetch_add(1, Ordering::Relaxed);
    }

    let mut log_raw_hex = String::new();
    let mut log_total_len = parsed.total_len;
    if let Some(ref dropped_raw) = outcome.dropped_raw {
        log_total_len = dropped_raw.len();
        let preview_end = dropped_raw.len().min(512);
        log_raw_hex = encode_hex(&dropped_raw[..preview_end]);
    }

    for emission in outcome.emissions {
        match emission {
            Emission::Send {
                raw,
                mut meta,
                delay_ms,
                is_duplicate,
                is_rst,
                reverse_direction,
            } => {
                if reverse_direction {
                    if let Some(ref mut addr) = meta.addr {
                        addr.flip_direction();
                    }
                }
                if !is_duplicate && log_raw_hex.is_empty() {
                    log_total_len = raw.len();
                    let preview_end = raw.len().min(512);
                    log_raw_hex = encode_hex(&raw[..preview_end]);
                }
                if !is_rst && !is_duplicate {
                    shared.counters.passed.fetch_add(1, Ordering::Relaxed);
                }
                shared.schedule_send(raw, meta, delay_ms);
            }
            Emission::HoldForIntercept {
                raw,
                meta,
                max_queue,
            } => {
                let preview_end = raw.len().min(512);
                log_raw_hex = encode_hex(&raw[..preview_end]);
                log_total_len = raw.len();
                let payload_offset = parsed.payload_offset.min(raw.len());
                let payload_hex = encode_hex(&raw[payload_offset..]);
                let raw_hex = encode_hex(&raw);

                let hold_id = pkt_id;

                let mut queued = false;
                if let Ok(mut q) = shared.intercept_queue.lock() {
                    if q.len() < max_queue {
                        q.insert(
                            hold_id,
                            HeldPacket {
                                info: InterceptedPacket {
                                    id: hold_id,
                                    timestamp_ms: ts,
                                    pid,
                                    direction,
                                    protocol: parsed.protocol,
                                    src: parsed.src_display(),
                                    dst: parsed.dst_display(),
                                    total_len: raw.len(),
                                    payload_offset,
                                    payload_len: raw.len().saturating_sub(payload_offset),
                                    raw_hex,
                                    payload_hex,
                                },
                                raw: raw.clone(),
                                meta: meta.clone(),
                            },
                        );
                        queued = true;
                        shared.intercept_revision.fetch_add(1, Ordering::AcqRel);
                        shared.counters.intercepted.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if !queued {
                    shared.counters.passed.fetch_add(1, Ordering::Relaxed);
                    let _ = shared.send_packet_now(raw, meta);
                }
            }
        }
    }

    shared.push_log(PacketRecord {
        id: pkt_id,
        timestamp_ms: ts,
        pid,
        direction,
        protocol: parsed.protocol,
        src: parsed.src_display(),
        dst: parsed.dst_display(),
        total_len: log_total_len,
        payload_offset: parsed.payload_offset,
        payload_len: log_total_len.saturating_sub(parsed.payload_offset),
        action: outcome.action_label,
        delay_ms: effective_delay_ms,
        tampered: outcome.tampered,
        raw_hex: log_raw_hex,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GraphEdge, GraphNode, NodeKind, Position};
    use crate::presets::built_in_presets;

    fn enqueue_test_held(engine: &ChaosEngine, id: u64, proto: Protocol, payload: &[u8]) {
        let raw = build_synthetic_ipv4_packet(proto, [10, 0, 0, 1], 50000, [10, 0, 0, 2], 7777, payload);
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let payload_offset = parsed.payload_offset;
        let held = HeldPacket {
            info: InterceptedPacket {
                id,
                timestamp_ms: now_ms(),
                pid: 4242,
                direction: Direction::Outbound,
                protocol: proto,
                src: parsed.src_display(),
                dst: parsed.dst_display(),
                total_len: raw.len(),
                payload_offset,
                payload_len: raw.len().saturating_sub(payload_offset),
                raw_hex: encode_hex(&raw),
                payload_hex: encode_hex(&raw[payload_offset..]),
            },
            raw,
            meta: PacketMeta { addr: None, pid: 4242 },
        };
        engine.shared.intercept_queue.lock().unwrap().insert(id, held);
        engine.shared.intercept_revision.fetch_add(1, Ordering::AcqRel);
    }

    #[test]
    fn resolve_intercept_preserves_packet_on_validation_error_and_handles_forward_drop() {
        let engine = ChaosEngine::new();
        enqueue_test_held(&engine, 1, Protocol::Tcp, b"HELLO");
        enqueue_test_held(&engine, 2, Protocol::Udp, b"ABCD");
        enqueue_test_held(&engine, 3, Protocol::Udp, b"DROP");

        let rev_before = engine.intercept_revision();

        let err = engine
            .resolve_intercept(
                1,
                InterceptDecision::Forward {
                    edited_payload_hex: Some("41 42".into()),
                },
            )
            .unwrap_err();
        assert!(err.contains("TCP manual edit must keep payload length"));
        assert_eq!(engine.list_intercepted().len(), 3);
        assert_eq!(engine.intercept_revision(), rev_before);

        engine
            .resolve_intercept(
                1,
                InterceptDecision::Forward {
                    edited_payload_hex: Some("57 4F 52 4C 44".into()),
                },
            )
            .unwrap();
        assert_eq!(engine.list_intercepted().len(), 2);
        assert!(engine.intercept_revision() > rev_before);

        engine
            .resolve_intercept(
                2,
                InterceptDecision::Forward {
                    edited_payload_hex: Some("DE AD BE EF 01 02 03".into()),
                },
            )
            .unwrap();

        engine.resolve_intercept(3, InterceptDecision::Drop).unwrap();
        assert!(engine.list_intercepted().is_empty());

        let stats = engine.stats();
        assert_eq!(stats.packets_passed, 2);
        assert_eq!(stats.packets_tampered, 2);
        assert_eq!(stats.packets_dropped, 1);
    }

    #[test]
    fn stop_flushes_queues_promptly_and_isolates_sessions() {
        let engine = ChaosEngine::new();
        let intercept_preset = built_in_presets()
            .into_iter()
            .find(|p| p.id == "manual-intercept")
            .unwrap();

        engine
            .start(EngineConfig {
                mode: CaptureMode::Simulation,
                target_pid: Some(4242),
                target_name: Some("Sim.exe".into()),
                include_children: false,
                graph: intercept_preset.graph,
            })
            .unwrap();

        enqueue_test_held(&engine, 9001, Protocol::Udp, b"STALE");
        engine
            .shared
            .schedule_send(vec![0u8; 32], PacketMeta { addr: None, pid: 1 }, 5_000);

        let stop_start = Instant::now();
        engine.stop();
        let stop_elapsed = stop_start.elapsed();

        assert!(
            stop_elapsed < Duration::from_millis(250),
            "stop() should wake worker threads promptly, took {stop_elapsed:?}"
        );
        assert!(!engine.stats().running);
        assert!(engine.list_intercepted().is_empty());
        assert!(engine.shared.delay_queue.lock().unwrap().is_empty());
        assert!(!engine.shared.pipeline_state.lock().unwrap().has_pending_reorders());

        engine
            .start(EngineConfig {
                mode: CaptureMode::Simulation,
                target_pid: None,
                target_name: None,
                include_children: false,
                graph: NodeGraph {
                    nodes: vec![GraphNode {
                        id: "src".into(),
                        label: "Src".into(),
                        position: Position { x: 0.0, y: 0.0 },
                        enabled: true,
                        kind: NodeKind::Source {
                            direction: Direction::Both,
                            protocol: Protocol::Any,
                        },
                    }],
                    edges: Vec::<GraphEdge>::new(),
                },
            })
            .unwrap();
        assert!(engine.list_intercepted().is_empty());
        engine.stop();
    }

    #[test]
    fn scheduler_flushes_expired_reorder_when_capture_is_idle() {
        let engine = ChaosEngine::new();
        let graph = NodeGraph {
            nodes: vec![
                GraphNode {
                    id: "src".into(),
                    label: "Src".into(),
                    position: Position { x: 0.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                },
                GraphNode {
                    id: "reorder".into(),
                    label: "Reorder".into(),
                    position: Position { x: 100.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionReorder {
                        window_size: 4,
                        max_delay_ms: 40,
                    },
                },
            ],
            edges: vec![GraphEdge {
                id: "e1".into(),
                source: "src".into(),
                target: "reorder".into(),
                source_handle: Some("out".into()),
                target_handle: None,
            }],
        };

        let compiled = CompiledPipeline::compile(&graph).unwrap();
        engine.shared.pipeline.store(Arc::new(compiled));
        engine.shared.running.store(true, Ordering::SeqCst);

        let s_sched = Arc::clone(&engine.shared);
        let sched = thread::spawn(move || run_scheduler_loop(s_sched));
        engine.push_worker(sched);

        let mut rng = StdRng::seed_from_u64(1);
        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [10, 0, 0, 1], 1111, [10, 0, 0, 2], 2222, b"lonely-syn");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        process_matched_packet(
            &engine.shared,
            &mut rng,
            42,
            Direction::Outbound,
            &parsed,
            raw,
            PacketMeta { addr: None, pid: 42 },
        );
        assert_eq!(engine.stats().packets_passed, 0);

        let deadline = Instant::now() + Duration::from_millis(500);
        while engine.stats().packets_passed == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(engine.stats().packets_passed, 1);
        assert!(!engine.shared.pipeline_state.lock().unwrap().has_pending_reorders());

        engine.stop();
    }

    #[test]
    fn reorder_window_flush_counts_and_logs_each_packet_once() {
        let engine = ChaosEngine::new();
        let graph = NodeGraph {
            nodes: vec![
                GraphNode {
                    id: "src".into(),
                    label: "Src".into(),
                    position: Position { x: 0.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                },
                GraphNode {
                    id: "delay".into(),
                    label: "Delay".into(),
                    position: Position { x: 100.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionDelay {
                        base_ms: 50,
                        jitter_ms: 0,
                    },
                },
                GraphNode {
                    id: "reorder".into(),
                    label: "Reorder".into(),
                    position: Position { x: 200.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionReorder {
                        window_size: 3,
                        max_delay_ms: 10,
                    },
                },
                GraphNode {
                    id: "tamper".into(),
                    label: "Tamper".into(),
                    position: Position { x: 300.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF 00".into(),
                        bit_flip_percent: 0.0,
                    },
                },
            ],
            edges: vec![
                GraphEdge {
                    id: "e1".into(),
                    source: "src".into(),
                    target: "delay".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e2".into(),
                    source: "delay".into(),
                    target: "reorder".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e3".into(),
                    source: "reorder".into(),
                    target: "tamper".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
            ],
        };

        let compiled = CompiledPipeline::compile(&graph).unwrap();
        engine.shared.pipeline.store(Arc::new(compiled));
        let mut rng = StdRng::seed_from_u64(42);

        for i in 1..=2u16 {
            let raw = build_synthetic_ipv4_packet(
                Protocol::Udp,
                [10, 0, 0, 1],
                3000 + i,
                [10, 0, 0, 2],
                7777,
                &[0x1A, 0x2B, i as u8],
            );
            let parsed = ParsedPacket::parse(&raw).unwrap();
            process_matched_packet(
                &engine.shared,
                &mut rng,
                55,
                Direction::Outbound,
                &parsed,
                raw,
                PacketMeta { addr: None, pid: 55 },
            );
        }

        let mid_stats = engine.stats();
        assert_eq!(mid_stats.packets_seen, 2);
        assert_eq!(mid_stats.packets_delayed, 0);
        assert_eq!(mid_stats.packets_tampered, 0);
        assert_eq!(mid_stats.packets_passed, 0);
        assert!(engine.drain_packet_logs().is_empty());

        let raw3 = build_synthetic_ipv4_packet(
            Protocol::Udp,
            [10, 0, 0, 1],
            3003,
            [10, 0, 0, 2],
            7777,
            &[0x1A, 0x2B, 3],
        );
        let parsed3 = ParsedPacket::parse(&raw3).unwrap();
        process_matched_packet(
            &engine.shared,
            &mut rng,
            55,
            Direction::Outbound,
            &parsed3,
            raw3,
            PacketMeta { addr: None, pid: 55 },
        );

        let stats = engine.stats();
        assert_eq!(stats.packets_seen, 3);
        assert_eq!(stats.packets_passed, 3);
        assert_eq!(stats.packets_delayed, 3);
        assert_eq!(stats.packets_tampered, 3);
        assert!((50.0..=60.0).contains(&stats.avg_delay_ms));

        let logs = engine.drain_packet_logs();
        assert_eq!(logs.len(), 3);
        let ids: HashSet<u64> = logs.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 3);
        let srcs: Vec<&str> = logs.iter().map(|r| r.src.as_str()).collect();
        assert_eq!(srcs, vec!["10.0.0.1:3003", "10.0.0.1:3002", "10.0.0.1:3001"]);
        for rec in &logs {
            assert_eq!(rec.pid, 55);
            assert_eq!(rec.action, "DELAY+REORDER+TAMPER");
            assert!(rec.tampered);
            assert!((50..=60).contains(&rec.delay_ms));
            assert!(rec.raw_hex.contains("FF00"));
        }
    }

    #[test]
    fn reorder_timeout_flush_logs_once_and_does_not_double_count_or_drop_raw_hex() {
        let engine = ChaosEngine::new();
        let graph = NodeGraph {
            nodes: vec![
                GraphNode {
                    id: "src".into(),
                    label: "Src".into(),
                    position: Position { x: 0.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                },
                GraphNode {
                    id: "delay".into(),
                    label: "Delay".into(),
                    position: Position { x: 100.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionDelay {
                        base_ms: 40,
                        jitter_ms: 0,
                    },
                },
                GraphNode {
                    id: "reorder".into(),
                    label: "Reorder".into(),
                    position: Position { x: 200.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionReorder {
                        window_size: 4,
                        max_delay_ms: 30,
                    },
                },
                GraphNode {
                    id: "tamper".into(),
                    label: "Tamper".into(),
                    position: Position { x: 300.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF 00".into(),
                        bit_flip_percent: 0.0,
                    },
                },
            ],
            edges: vec![
                GraphEdge {
                    id: "e1".into(),
                    source: "src".into(),
                    target: "delay".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e2".into(),
                    source: "delay".into(),
                    target: "reorder".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e3".into(),
                    source: "reorder".into(),
                    target: "tamper".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
            ],
        };

        let compiled = CompiledPipeline::compile(&graph).unwrap();
        engine.shared.pipeline.store(Arc::new(compiled));
        engine.shared.running.store(true, Ordering::SeqCst);

        let s_sched = Arc::clone(&engine.shared);
        let sched = thread::spawn(move || run_scheduler_loop(s_sched));
        engine.push_worker(sched);

        let mut rng = StdRng::seed_from_u64(7);
        for i in 1..=2u16 {
            let raw = build_synthetic_ipv4_packet(
                Protocol::Udp,
                [10, 0, 0, 1],
                4000 + i,
                [10, 0, 0, 2],
                7777,
                &[0x1A, 0x2B, i as u8],
            );
            let parsed = ParsedPacket::parse(&raw).unwrap();
            process_matched_packet(
                &engine.shared,
                &mut rng,
                77,
                Direction::Outbound,
                &parsed,
                raw,
                PacketMeta { addr: None, pid: 77 },
            );
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        while engine.stats().packets_passed < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }

        let stats = engine.stats();
        assert_eq!(stats.packets_seen, 2);
        assert_eq!(stats.packets_passed, 2);
        assert_eq!(stats.packets_delayed, 2);
        assert_eq!(stats.packets_tampered, 2);

        let logs = engine.drain_packet_logs();
        assert_eq!(logs.len(), 2);
        for rec in &logs {
            assert_eq!(rec.pid, 77);
            assert_eq!(rec.action, "DELAY+REORDER+TAMPER");
            assert!(rec.tampered);
            assert!(!rec.raw_hex.is_empty());
            assert!(rec.raw_hex.contains("FF00"));
        }

        engine.stop();
    }

    #[test]
    fn reorder_window_into_intercept_and_timeout_into_drop_preserve_metadata() {
        let engine = ChaosEngine::new();
        let intercept_graph = NodeGraph {
            nodes: vec![
                GraphNode {
                    id: "src".into(),
                    label: "Src".into(),
                    position: Position { x: 0.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                },
                GraphNode {
                    id: "reorder".into(),
                    label: "Reorder".into(),
                    position: Position { x: 100.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionReorder {
                        window_size: 3,
                        max_delay_ms: 50,
                    },
                },
                GraphNode {
                    id: "pause".into(),
                    label: "Pause".into(),
                    position: Position { x: 200.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionIntercept { max_queue: 16 },
                },
            ],
            edges: vec![
                GraphEdge {
                    id: "e1".into(),
                    source: "src".into(),
                    target: "reorder".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e2".into(),
                    source: "reorder".into(),
                    target: "pause".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
            ],
        };
        engine
            .shared
            .pipeline
            .store(Arc::new(CompiledPipeline::compile(&intercept_graph).unwrap()));
        let mut rng = StdRng::seed_from_u64(1);
        for i in 1..=3u16 {
            let raw = build_synthetic_ipv4_packet(
                Protocol::Udp,
                [10, 0, 0, 1],
                5000 + i,
                [10, 0, 0, 2],
                7777,
                b"hold",
            );
            let parsed = ParsedPacket::parse(&raw).unwrap();
            process_matched_packet(
                &engine.shared,
                &mut rng,
                88,
                Direction::Outbound,
                &parsed,
                raw,
                PacketMeta { addr: None, pid: 88 },
            );
        }
        let held = engine.list_intercepted();
        assert_eq!(held.len(), 3);
        let held_ids: HashSet<u64> = held.iter().map(|h| h.id).collect();
        assert_eq!(held_ids.len(), 3);
        assert_eq!(engine.stats().packets_intercepted, 3);
        assert_eq!(engine.stats().packets_delayed, 0);

        let drop_engine = ChaosEngine::new();
        let drop_graph = NodeGraph {
            nodes: vec![
                GraphNode {
                    id: "src".into(),
                    label: "Src".into(),
                    position: Position { x: 0.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                },
                GraphNode {
                    id: "delay".into(),
                    label: "Delay".into(),
                    position: Position { x: 100.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionDelay {
                        base_ms: 50,
                        jitter_ms: 0,
                    },
                },
                GraphNode {
                    id: "reorder".into(),
                    label: "Reorder".into(),
                    position: Position { x: 200.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionReorder {
                        window_size: 4,
                        max_delay_ms: 30,
                    },
                },
                GraphNode {
                    id: "drop".into(),
                    label: "Drop".into(),
                    position: Position { x: 300.0, y: 0.0 },
                    enabled: true,
                    kind: NodeKind::ActionDrop {
                        percent: 100.0,
                        burst_count: 1,
                    },
                },
            ],
            edges: vec![
                GraphEdge {
                    id: "e1".into(),
                    source: "src".into(),
                    target: "delay".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e2".into(),
                    source: "delay".into(),
                    target: "reorder".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
                GraphEdge {
                    id: "e3".into(),
                    source: "reorder".into(),
                    target: "drop".into(),
                    source_handle: Some("out".into()),
                    target_handle: None,
                },
            ],
        };
        drop_engine
            .shared
            .pipeline
            .store(Arc::new(CompiledPipeline::compile(&drop_graph).unwrap()));
        drop_engine.shared.running.store(true, Ordering::SeqCst);
        let s_sched = Arc::clone(&drop_engine.shared);
        let sched = thread::spawn(move || run_scheduler_loop(s_sched));
        drop_engine.push_worker(sched);

        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [10, 0, 0, 1], 6001, [10, 0, 0, 2], 7777, b"bye");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        process_matched_packet(
            &drop_engine.shared,
            &mut rng,
            99,
            Direction::Outbound,
            &parsed,
            raw,
            PacketMeta { addr: None, pid: 99 },
        );

        let deadline = Instant::now() + Duration::from_millis(500);
        while drop_engine.stats().packets_dropped == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }

        let dstats = drop_engine.stats();
        assert_eq!(dstats.packets_seen, 1);
        assert_eq!(dstats.packets_dropped, 1);
        assert_eq!(dstats.packets_passed, 0);
        assert_eq!(dstats.packets_delayed, 0);

        let dlogs = drop_engine.drain_packet_logs();
        assert_eq!(dlogs.len(), 1);
        assert_eq!(dlogs[0].pid, 99);
        assert_eq!(dlogs[0].action, "DELAY+REORDER+DROP");
        assert_eq!(dlogs[0].delay_ms, 0);
        assert!(!dlogs[0].raw_hex.is_empty());

        drop_engine.stop();
    }
}
