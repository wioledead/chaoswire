export type Protocol = "any" | "tcp" | "udp" | "icmp";
export type Direction = "both" | "outbound" | "inbound";
export type CaptureMode = "live_win_divert" | "simulation";

export type NodeKind =
  | { type: "source"; direction: Direction; protocol: Protocol }
  | { type: "filter_port"; port_min: number; port_max: number; match_src: boolean; match_dst: boolean }
  | { type: "filter_length"; min_bytes: number; max_bytes: number }
  | { type: "filter_payload"; pattern: string; ascii_mode: boolean }
  | { type: "filter_nth"; every_n: number; offset: number }
  | { type: "filter_chance"; percent: number }
  | { type: "action_delay"; base_ms: number; jitter_ms: number }
  | { type: "action_drop"; percent: number; burst_count: number }
  | { type: "action_duplicate"; copies: number; percent: number }
  | { type: "action_reorder"; window_size: number; max_delay_ms: number }
  | { type: "action_throttle"; kbps: number }
  | { type: "action_tamper"; find_hex: string; replace_hex: string; bit_flip_percent: number }
  | { type: "action_reset"; percent: number }
  | { type: "action_intercept"; max_queue: number };

export interface GraphNode {
  id: string;
  label: string;
  position: { x: number; y: number };
  enabled: boolean;
  kind: NodeKind;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  source_handle?: string | null;
  target_handle?: string | null;
}

export interface NodeGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface ChaosPreset {
  id: string;
  name: string;
  summary: string;
  graph: NodeGraph;
}

export interface ProcessInfo {
  pid: number;
  parent_pid: number;
  name: string;
  exe_path: string;
  tcp_connections: number;
  udp_endpoints: number;
  child_pids: number[];
}

export interface PacketRecord {
  id: number;
  timestamp_ms: number;
  pid: number;
  direction: Direction;
  protocol: Protocol;
  src: string;
  dst: string;
  total_len: number;
  payload_offset: number;
  payload_len: number;
  action: string;
  delay_ms: number;
  tampered: boolean;
  raw_hex: string;
}

export interface InterceptedPacket {
  id: number;
  timestamp_ms: number;
  pid: number;
  direction: Direction;
  protocol: Protocol;
  src: string;
  dst: string;
  total_len: number;
  payload_offset: number;
  payload_len: number;
  raw_hex: string;
  payload_hex: string;
}

export type InterceptDecision =
  | { action: "forward"; edited_payload_hex: string | null }
  | { action: "drop" };

export interface EngineConfig {
  mode: CaptureMode;
  target_pid: number | null;
  target_name: string | null;
  include_children: boolean;
  graph: NodeGraph;
}

export interface EngineStats {
  running: boolean;
  mode: CaptureMode;
  target_pid: number | null;
  target_name: string | null;
  include_children: boolean;
  active_pids: number[];
  packets_seen: number;
  packets_passed: number;
  packets_dropped: number;
  packets_delayed: number;
  packets_duplicated: number;
  packets_tampered: number;
  packets_reset: number;
  packets_intercepted: number;
  intercept_queue_len: number;
  pps: number;
  avg_delay_ms: number;
  windivert_available: boolean;
  is_elevated: boolean;
  last_error: string | null;
}

export interface TelemetryBatch {
  stats: EngineStats;
  packets: PacketRecord[];
  intercepted: InterceptedPacket[] | null;
}
