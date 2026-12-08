use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Both,
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    LiveWinDivert,
    Simulation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Position {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeKind {
    Source {
        direction: Direction,
        protocol: Protocol,
    },
    FilterPort {
        port_min: u16,
        port_max: u16,
        match_src: bool,
        match_dst: bool,
    },
    FilterLength {
        min_bytes: usize,
        max_bytes: usize,
    },
    FilterPayload {
        pattern: String,
        ascii_mode: bool,
    },
    FilterNth {
        every_n: u32,
        offset: u32,
    },
    FilterChance {
        percent: f32,
    },
    ActionDelay {
        base_ms: u32,
        jitter_ms: u32,
    },
    ActionDrop {
        percent: f32,
        burst_count: u32,
    },
    ActionDuplicate {
        copies: u8,
        percent: f32,
    },
    ActionReorder {
        window_size: u8,
        max_delay_ms: u32,
    },
    ActionThrottle {
        kbps: u32,
    },
    ActionTamper {
        find_hex: String,
        replace_hex: String,
        bit_flip_percent: f32,
    },
    ActionReset {
        percent: f32,
    },
    ActionIntercept {
        max_queue: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub position: Position,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub kind: NodeKind,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub source_handle: Option<String>,
    #[serde(default)]
    pub target_handle: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosPreset {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub graph: NodeGraph,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: String,
    pub tcp_connections: u32,
    pub udp_endpoints: u32,
    pub child_pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketRecord {
    pub id: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub direction: Direction,
    pub protocol: Protocol,
    pub src: String,
    pub dst: String,
    pub total_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub action: String,
    pub delay_ms: u32,
    pub tampered: bool,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptedPacket {
    pub id: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub direction: Direction,
    pub protocol: Protocol,
    pub src: String,
    pub dst: String,
    pub total_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub raw_hex: String,
    pub payload_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptDecision {
    Forward {
        edited_payload_hex: Option<String>,
    },
    Drop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub mode: CaptureMode,
    pub target_pid: Option<u32>,
    pub target_name: Option<String>,
    pub include_children: bool,
    pub graph: NodeGraph,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStats {
    pub running: bool,
    pub mode: CaptureMode,
    pub target_pid: Option<u32>,
    pub target_name: Option<String>,
    pub include_children: bool,
    pub active_pids: Vec<u32>,
    pub packets_seen: u64,
    pub packets_passed: u64,
    pub packets_dropped: u64,
    pub packets_delayed: u64,
    pub packets_duplicated: u64,
    pub packets_tampered: u64,
    pub packets_reset: u64,
    pub packets_intercepted: u64,
    pub intercept_queue_len: usize,
    pub pps: u64,
    pub avg_delay_ms: f64,
    pub windivert_available: bool,
    pub is_elevated: bool,
    pub last_error: Option<String>,
}
