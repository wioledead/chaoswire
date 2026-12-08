use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::{Direction, NodeGraph, NodeKind, Protocol};
use crate::packet::parse_hex_bytes;

pub const MAX_GRAPH_NODES: usize = 256;
pub const MAX_DELAY_MS: u32 = 60_000;
pub const MAX_BURST_COUNT: u32 = 10_000;
pub const MAX_NTH: u32 = 1_000_000;
pub const MAX_THROTTLE_KBPS: u32 = 10_000_000;

static NEXT_PIPELINE_GENERATION: AtomicU64 = AtomicU64::new(1);

fn clamp_percent(val: f32) -> f32 {
    if val.is_nan() {
        0.0
    } else {
        val.clamp(0.0, 100.0)
    }
}

#[derive(Debug, Clone)]
pub enum CompiledKind {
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
        needle: Vec<u8>,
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
        bytes_per_sec: f64,
    },
    ActionTamper {
        find: Vec<u8>,
        replace: Vec<u8>,
        bit_flip_percent: f32,
    },
    ActionReset {
        percent: f32,
    },
    ActionIntercept {
        max_queue: usize,
    },
}

#[derive(Debug, Clone)]
pub struct CompiledNode {
    pub id: String,
    pub enabled: bool,
    pub kind: CompiledKind,
    pub pass_next: Vec<usize>,
    pub reject_next: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledPipeline {
    pub generation: u64,
    pub nodes: Vec<CompiledNode>,
    pub entry_indices: Vec<usize>,
}

impl CompiledPipeline {
    pub fn compile(graph: &NodeGraph) -> Result<Self, String> {
        if graph.nodes.len() > MAX_GRAPH_NODES {
            return Err(format!(
                "Graph has {} nodes, exceeding limit of {MAX_GRAPH_NODES}",
                graph.nodes.len()
            ));
        }

        let mut id_to_idx = HashMap::with_capacity(graph.nodes.len());
        let mut nodes = Vec::with_capacity(graph.nodes.len());
        let mut entry_indices = Vec::new();

        for (idx, gnode) in graph.nodes.iter().enumerate() {
            if id_to_idx.insert(gnode.id.clone(), idx).is_some() {
                return Err(format!("Duplicate node id '{}'", gnode.id));
            }
            let kind = match &gnode.kind {
                NodeKind::Source {
                    direction,
                    protocol,
                } => {
                    entry_indices.push(idx);
                    CompiledKind::Source {
                        direction: *direction,
                        protocol: *protocol,
                    }
                }
                NodeKind::FilterPort {
                    port_min,
                    port_max,
                    match_src,
                    match_dst,
                } => CompiledKind::FilterPort {
                    port_min: (*port_min).min(*port_max),
                    port_max: (*port_min).max(*port_max),
                    match_src: *match_src,
                    match_dst: *match_dst,
                },
                NodeKind::FilterLength {
                    min_bytes,
                    max_bytes,
                } => CompiledKind::FilterLength {
                    min_bytes: (*min_bytes).min(*max_bytes),
                    max_bytes: (*min_bytes).max(*max_bytes),
                },
                NodeKind::FilterPayload {
                    pattern,
                    ascii_mode,
                } => {
                    let needle = if *ascii_mode {
                        pattern.as_bytes().to_vec()
                    } else {
                        parse_hex_bytes(pattern)
                            .map_err(|e| format!("Node '{}': {}", gnode.label, e))?
                    };
                    CompiledKind::FilterPayload { needle }
                }
                NodeKind::FilterNth { every_n, offset } => CompiledKind::FilterNth {
                    every_n: (*every_n).clamp(1, MAX_NTH),
                    offset: (*offset).min(MAX_NTH),
                },
                NodeKind::FilterChance { percent } => CompiledKind::FilterChance {
                    percent: clamp_percent(*percent),
                },
                NodeKind::ActionDelay { base_ms, jitter_ms } => CompiledKind::ActionDelay {
                    base_ms: (*base_ms).min(MAX_DELAY_MS),
                    jitter_ms: (*jitter_ms).min(MAX_DELAY_MS),
                },
                NodeKind::ActionDrop {
                    percent,
                    burst_count,
                } => CompiledKind::ActionDrop {
                    percent: clamp_percent(*percent),
                    burst_count: (*burst_count).clamp(1, MAX_BURST_COUNT),
                },
                NodeKind::ActionDuplicate { copies, percent } => CompiledKind::ActionDuplicate {
                    copies: (*copies).clamp(1, 5),
                    percent: clamp_percent(*percent),
                },
                NodeKind::ActionReorder {
                    window_size,
                    max_delay_ms,
                } => CompiledKind::ActionReorder {
                    window_size: (*window_size).clamp(2, 16),
                    max_delay_ms: (*max_delay_ms).clamp(10, MAX_DELAY_MS),
                },
                NodeKind::ActionThrottle { kbps } => CompiledKind::ActionThrottle {
                    bytes_per_sec: ((*kbps).clamp(1, MAX_THROTTLE_KBPS) as f64) * 125.0,
                },
                NodeKind::ActionTamper {
                    find_hex,
                    replace_hex,
                    bit_flip_percent,
                } => {
                    let find = parse_hex_bytes(find_hex)
                        .map_err(|e| format!("Node '{}' find_hex: {}", gnode.label, e))?;
                    let replace = parse_hex_bytes(replace_hex)
                        .map_err(|e| format!("Node '{}' replace_hex: {}", gnode.label, e))?;
                    if !find.is_empty() && find.len() != replace.len() {
                        return Err(format!(
                            "Node '{}': find_hex ({} B) and replace_hex ({} B) must have equal byte length",
                            gnode.label,
                            find.len(),
                            replace.len()
                        ));
                    }
                    CompiledKind::ActionTamper {
                        find,
                        replace,
                        bit_flip_percent: clamp_percent(*bit_flip_percent),
                    }
                }
                NodeKind::ActionReset { percent } => CompiledKind::ActionReset {
                    percent: clamp_percent(*percent),
                },
                NodeKind::ActionIntercept { max_queue } => CompiledKind::ActionIntercept {
                    max_queue: (*max_queue).clamp(1, 256),
                },
            };

            nodes.push(CompiledNode {
                id: gnode.id.clone(),
                enabled: gnode.enabled,
                kind,
                pass_next: Vec::new(),
                reject_next: Vec::new(),
            });
        }

        for edge in &graph.edges {
            if let (Some(&src_idx), Some(&dst_idx)) =
                (id_to_idx.get(&edge.source), id_to_idx.get(&edge.target))
            {
                if src_idx == dst_idx {
                    continue;
                }
                let is_reject = edge
                    .source_handle
                    .as_deref()
                    .map(|h| h == "reject")
                    .unwrap_or(false);
                if is_reject {
                    nodes[src_idx].reject_next.push(dst_idx);
                } else {
                    nodes[src_idx].pass_next.push(dst_idx);
                }
            }
        }

        Ok(Self {
            generation: NEXT_PIPELINE_GENERATION.fetch_add(1, Ordering::Relaxed),
            nodes,
            entry_indices,
        })
    }
}
