import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ChaosPreset,
  EngineConfig,
  EngineStats,
  InterceptDecision,
  InterceptedPacket,
  NodeGraph,
  ProcessInfo,
  TelemetryBatch,
} from "./types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const FALLBACK_PRESETS: ChaosPreset[] = [
  {
    id: "udp-nth-split",
    name: "UDP Split: Delay 3rd + Tamper Rest",
    summary: "Matches outbound UDP > 100B, delays every 3rd packet by 400ms, tampers 1A2B -> FF00 in the rest.",
    graph: {
      nodes: [
        { id: "src", label: "Process Traffic", position: { x: 40, y: 150 }, enabled: true, kind: { type: "source", direction: "outbound", protocol: "udp" } },
        { id: "len", label: "Packet > 100B", position: { x: 310, y: 150 }, enabled: true, kind: { type: "filter_length", min_bytes: 100, max_bytes: 65535 } },
        { id: "nth", label: "Every 3rd Packet", position: { x: 580, y: 150 }, enabled: true, kind: { type: "filter_nth", every_n: 3, offset: 0 } },
        { id: "delay", label: "Delay 400ms", position: { x: 860, y: 70 }, enabled: true, kind: { type: "action_delay", base_ms: 400, jitter_ms: 45 } },
        { id: "tamper", label: "Replace 1A2B -> FF00", position: { x: 860, y: 240 }, enabled: true, kind: { type: "action_tamper", find_hex: "1A 2B", replace_hex: "FF 00", bit_flip_percent: 0 } },
      ],
      edges: [
        { id: "e1", source: "src", target: "len", source_handle: "out" },
        { id: "e2", source: "len", target: "nth", source_handle: "pass" },
        { id: "e3", source: "nth", target: "delay", source_handle: "pass" },
        { id: "e4", source: "nth", target: "tamper", source_handle: "reject" },
      ],
    },
  },
  {
    id: "bad-3g",
    name: "Subway 3G (Lag + Loss + Throttle)",
    summary: "Simulates poor mobile reception: 280ms +/-120ms latency, 8% burst packet loss, 256 kbps cap.",
    graph: {
      nodes: [
        { id: "src", label: "All Traffic", position: { x: 40, y: 140 }, enabled: true, kind: { type: "source", direction: "both", protocol: "any" } },
        { id: "delay", label: "High Jitter Lag", position: { x: 310, y: 140 }, enabled: true, kind: { type: "action_delay", base_ms: 280, jitter_ms: 120 } },
        { id: "drop", label: "Burst Drop 8%", position: { x: 590, y: 140 }, enabled: true, kind: { type: "action_drop", percent: 8, burst_count: 2 } },
        { id: "throttle", label: "Cap 256 kbps", position: { x: 870, y: 140 }, enabled: true, kind: { type: "action_throttle", kbps: 256 } },
      ],
      edges: [
        { id: "e1", source: "src", target: "delay", source_handle: "out" },
        { id: "e2", source: "delay", target: "drop", source_handle: "out" },
        { id: "e3", source: "drop", target: "throttle", source_handle: "out" },
      ],
    },
  },
  {
    id: "flaky-wifi",
    name: "Flaky Wi-Fi (Reorder + Duplicate)",
    summary: "Shuffles packet delivery order, duplicates 10% of frames, and adds intermittent jitter spikes.",
    graph: {
      nodes: [
        { id: "src", label: "All Traffic", position: { x: 40, y: 140 }, enabled: true, kind: { type: "source", direction: "both", protocol: "any" } },
        { id: "reorder", label: "Out-of-Order (4)", position: { x: 320, y: 140 }, enabled: true, kind: { type: "action_reorder", window_size: 4, max_delay_ms: 180 } },
        { id: "dup", label: "Duplicate 10%", position: { x: 600, y: 140 }, enabled: true, kind: { type: "action_duplicate", copies: 1, percent: 10 } },
        { id: "lag", label: "Jitter 65ms", position: { x: 870, y: 140 }, enabled: true, kind: { type: "action_delay", base_ms: 40, jitter_ms: 65 } },
      ],
      edges: [
        { id: "e1", source: "src", target: "reorder", source_handle: "out" },
        { id: "e2", source: "reorder", target: "dup", source_handle: "out" },
        { id: "e3", source: "dup", target: "lag", source_handle: "out" },
      ],
    },
  },
  {
    id: "pattern-reset",
    name: "Kill Connection on Header Match",
    summary: "Watches outbound TCP payloads for a target signature (e.g. AUTH / POST) and injects an instant TCP RST.",
    graph: {
      nodes: [
        { id: "src", label: "Outbound TCP", position: { x: 40, y: 140 }, enabled: true, kind: { type: "source", direction: "outbound", protocol: "tcp" } },
        { id: "match", label: "Match 'AUTH'", position: { x: 330, y: 140 }, enabled: true, kind: { type: "filter_payload", pattern: "AUTH", ascii_mode: true } },
        { id: "rst", label: "Inject TCP RST", position: { x: 630, y: 140 }, enabled: true, kind: { type: "action_reset", percent: 100 } },
      ],
      edges: [
        { id: "e1", source: "src", target: "match", source_handle: "out" },
        { id: "e2", source: "match", target: "rst", source_handle: "pass" },
      ],
    },
  },
  {
    id: "manual-intercept",
    name: "Manual Intercept & Hex Tamper",
    summary: "Pauses matching packets in the Intercept Queue so you can inspect, edit hex bytes, and forward manually.",
    graph: {
      nodes: [
        { id: "src", label: "Outbound Traffic", position: { x: 40, y: 140 }, enabled: true, kind: { type: "source", direction: "outbound", protocol: "any" } },
        { id: "len", label: "Packet > 48B", position: { x: 330, y: 140 }, enabled: true, kind: { type: "filter_length", min_bytes: 48, max_bytes: 65535 } },
        { id: "pause", label: "Pause for Manual Edit", position: { x: 630, y: 140 }, enabled: true, kind: { type: "action_intercept", max_queue: 24 } },
      ],
      edges: [
        { id: "e1", source: "src", target: "len", source_handle: "out" },
        { id: "e2", source: "len", target: "pause", source_handle: "pass" },
      ],
    },
  },
];

const FALLBACK_PROCESSES: ProcessInfo[] = [
  { pid: 4820, parent_pid: 1020, name: "NetcodeDemo.exe", exe_path: "C:\\Dev\\Game\\NetcodeDemo.exe", tcp_connections: 3, udp_endpoints: 2, child_pids: [4892] },
  { pid: 9240, parent_pid: 1020, name: "chrome.exe", exe_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe", tcp_connections: 28, udp_endpoints: 6, child_pids: [9244, 9260, 9310] },
  { pid: 6112, parent_pid: 1020, name: "Telegram.exe", exe_path: "C:\\Users\\dev\\AppData\\Roaming\\Telegram\\Telegram.exe", tcp_connections: 6, udp_endpoints: 1, child_pids: [] },
];

export const EMPTY_STATS: EngineStats = {
  running: false,
  mode: "simulation",
  target_pid: null,
  target_name: null,
  include_children: true,
  active_pids: [],
  packets_seen: 0,
  packets_passed: 0,
  packets_dropped: 0,
  packets_delayed: 0,
  packets_duplicated: 0,
  packets_tampered: 0,
  packets_reset: 0,
  packets_intercepted: 0,
  intercept_queue_len: 0,
  pps: 0,
  avg_delay_ms: 0,
  windivert_available: false,
  is_elevated: false,
  last_error: null,
};

let browserTimer: number | null = null;
let browserListeners: Array<(b: TelemetryBatch) => void> = [];
let browserStats: EngineStats = { ...EMPTY_STATS };
let browserSeq = 1;
let browserIntercepted: InterceptedPacket[] = [];
let browserGraph: NodeGraph = FALLBACK_PRESETS[0].graph;

function emitBrowser(packets: TelemetryBatch["packets"]) {
  const batch: TelemetryBatch = {
    stats: { ...browserStats, intercept_queue_len: browserIntercepted.length },
    packets,
    intercepted: [...browserIntercepted],
  };
  browserListeners.forEach((cb) => cb(batch));
}

export async function listProcesses(): Promise<ProcessInfo[]> {
  if (isTauriRuntime()) return invoke<ProcessInfo[]>("cmd_list_processes");
  return FALLBACK_PROCESSES;
}

export async function getPresets(): Promise<ChaosPreset[]> {
  if (isTauriRuntime()) return invoke<ChaosPreset[]>("cmd_get_presets");
  return FALLBACK_PRESETS;
}

export async function getStats(): Promise<EngineStats> {
  if (isTauriRuntime()) return invoke<EngineStats>("cmd_get_stats");
  return browserStats;
}

export async function startEngine(config: EngineConfig): Promise<EngineStats> {
  if (isTauriRuntime()) return invoke<EngineStats>("cmd_start_engine", { config });
  browserGraph = config.graph;
  browserIntercepted = [];
  browserStats = {
    ...EMPTY_STATS,
    running: true,
    mode: "simulation",
    target_pid: config.target_pid ?? 4820,
    target_name: config.target_name ?? "NetcodeDemo.exe",
    include_children: config.include_children,
    active_pids: [config.target_pid ?? 4820],
  };
  if (browserTimer) window.clearInterval(browserTimer);
  browserTimer = window.setInterval(() => {
    const id = browserSeq++;
    const hasIntercept = browserGraph.nodes.some((n) => n.enabled && n.kind.type === "action_intercept");
    const hasDrop = browserGraph.nodes.some((n) => n.enabled && n.kind.type === "action_drop");
    const isDelayed = id % 3 === 0;
    const isDropped = hasDrop && id % 7 === 0;
    const isIntercept = hasIntercept && browserIntercepted.length < 6;
    const action = isIntercept ? "INTERCEPT" : isDropped ? "DROP" : isDelayed ? "DELAY" : "TAMPER";
    const delayMs = isDelayed ? 412 : 0;
    const payloadHex = isDelayed
      ? "5449434B1A2B0001706F733D3134322E382C36342E323B68703D3130303B73746174653D414C495645"
      : "5449434BFF000001706F733D3134322E382C36342E323B68703D3130303B73746174653D414C495645";
    const hdrHex = "4500007C0000400040110000C0A8012ACB007112C7381E6100680000";
    const rawHex = hdrHex + payloadHex;

    browserStats.packets_seen += 1;
    browserStats.pps = 6;
    if (isDropped) browserStats.packets_dropped += 1;
    else if (isIntercept) browserStats.packets_intercepted += 1;
    else {
      browserStats.packets_passed += 1;
      if (isDelayed) {
        browserStats.packets_delayed += 1;
        browserStats.avg_delay_ms = 398;
      } else {
        browserStats.packets_tampered += 1;
      }
    }

    if (isIntercept) {
      browserIntercepted.push({
        id,
        timestamp_ms: Date.now(),
        pid: browserStats.target_pid ?? 4820,
        direction: "outbound",
        protocol: "udp",
        src: "192.168.1.42:51000",
        dst: "203.0.113.18:7777",
        total_len: rawHex.length / 2,
        payload_offset: 28,
        payload_len: payloadHex.length / 2,
        raw_hex: rawHex,
        payload_hex: payloadHex,
      });
    }

    emitBrowser([
      {
        id,
        timestamp_ms: Date.now(),
        pid: browserStats.target_pid ?? 4820,
        direction: id % 4 === 0 ? "inbound" : "outbound",
        protocol: id % 5 === 0 ? "tcp" : "udp",
        src: "192.168.1.42:51000",
        dst: "203.0.113.18:7777",
        total_len: rawHex.length / 2,
        payload_offset: 28,
        payload_len: payloadHex.length / 2,
        action,
        delay_ms: delayMs,
        tampered: action === "TAMPER",
        raw_hex: rawHex,
      },
    ]);
  }, 240);
  emitBrowser([]);
  return browserStats;
}

export async function stopEngine(): Promise<EngineStats> {
  if (isTauriRuntime()) return invoke<EngineStats>("cmd_stop_engine");
  if (browserTimer) {
    window.clearInterval(browserTimer);
    browserTimer = null;
  }
  browserStats = { ...browserStats, running: false, pps: 0 };
  browserIntercepted = [];
  emitBrowser([]);
  return browserStats;
}

export async function updateGraph(graph: NodeGraph): Promise<void> {
  if (isTauriRuntime()) return invoke("cmd_update_graph", { graph });
  browserGraph = graph;
}

export async function resolveIntercept(packetId: number, decision: InterceptDecision): Promise<void> {
  if (isTauriRuntime()) return invoke("cmd_resolve_intercept", { packetId, decision });
  browserIntercepted = browserIntercepted.filter((p) => p.id !== packetId);
  if (decision.action === "drop") browserStats.packets_dropped += 1;
  else browserStats.packets_passed += 1;
  emitBrowser([]);
}

export async function subscribeTelemetry(cb: (batch: TelemetryBatch) => void): Promise<UnlistenFn> {
  if (isTauriRuntime()) {
    return listen<TelemetryBatch>("chaos://telemetry", (event) => cb(event.payload));
  }
  browserListeners.push(cb);
  return () => {
    browserListeners = browserListeners.filter((fn) => fn !== cb);
  };
}
