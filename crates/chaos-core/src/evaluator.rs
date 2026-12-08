use std::collections::HashMap;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::compiler::{CompiledKind, CompiledPipeline};
use crate::model::{Direction, Protocol};
use crate::packet::{
    build_tcp_rst_pair, recalculate_checksums, replace_bytes_in_place, ParsedPacket,
};

pub const MAX_THROTTLE_WAIT_MS: u64 = 2_000;

#[derive(Debug, Clone)]
pub struct ReorderStashItem<M> {
    pub raw: Vec<u8>,
    pub meta: M,
    pub parsed: ParsedPacket,
    pub direction: Direction,
    pub delay_ms: u32,
    pub tampered: bool,
    pub duplicated: u32,
    pub tags: Vec<&'static str>,
    pub remaining_stack: Vec<usize>,
    pub steps_left: usize,
    pub pipeline_gen: u64,
    pub deadline: Instant,
}

#[derive(Debug)]
pub struct PipelineState<M> {
    nth_counters: HashMap<String, u64>,
    burst_drop_remaining: HashMap<String, u32>,
    throttle_next_slot: HashMap<String, Instant>,
    reorder_buffers: HashMap<String, Vec<ReorderStashItem<M>>>,
}

impl<M> Default for PipelineState<M> {
    fn default() -> Self {
        Self {
            nth_counters: HashMap::new(),
            burst_drop_remaining: HashMap::new(),
            throttle_next_slot: HashMap::new(),
            reorder_buffers: HashMap::new(),
        }
    }
}

impl<M> PipelineState<M> {
    pub fn clear(&mut self) {
        self.nth_counters.clear();
        self.burst_drop_remaining.clear();
        self.throttle_next_slot.clear();
        self.reorder_buffers.clear();
    }

    pub fn drain_reorder_buffers(&mut self) -> Vec<ReorderStashItem<M>> {
        let mut flushed = Vec::new();
        for buf in self.reorder_buffers.values_mut() {
            flushed.append(buf);
        }
        flushed
    }

    pub fn next_reorder_deadline(&self) -> Option<Instant> {
        self.reorder_buffers
            .values()
            .flat_map(|buf| buf.iter().map(|item| item.deadline))
            .min()
    }

    pub fn has_pending_reorders(&self) -> bool {
        self.reorder_buffers.values().any(|buf| !buf.is_empty())
    }
}

#[derive(Debug)]
pub struct FlushedReorder<M> {
    pub parsed: ParsedPacket,
    pub direction: Direction,
    pub meta: M,
    pub outcome: EvalOutcome<M>,
}

#[derive(Debug)]
pub enum Emission<M> {
    Send {
        raw: Vec<u8>,
        meta: M,
        delay_ms: u32,
        is_duplicate: bool,
        is_rst: bool,
        reverse_direction: bool,
    },
    HoldForIntercept {
        raw: Vec<u8>,
        meta: M,
        max_queue: usize,
    },
}

#[derive(Debug)]
pub struct EvalOutcome<M> {
    pub emissions: Vec<Emission<M>>,
    pub action_label: String,
    pub delay_ms: u32,
    pub tampered: bool,
    pub dropped: bool,
    pub duplicated: u32,
    pub reset: bool,
    pub intercepted: bool,
    pub stashed: bool,
    pub flushed: Vec<FlushedReorder<M>>,
    pub dropped_raw: Option<Vec<u8>>,
}

fn push_unique_tag(tags: &mut Vec<&'static str>, tag: &'static str) {
    if !tags.contains(&tag) {
        tags.push(tag);
    }
}

pub fn evaluate_packet<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    direction: Direction,
    parsed: &ParsedPacket,
    raw: Vec<u8>,
    meta: M,
) -> EvalOutcome<M> {
    evaluate_packet_at(pipeline, state, rng, direction, parsed, raw, meta, Instant::now())
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_packet_at<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    direction: Direction,
    parsed: &ParsedPacket,
    raw: Vec<u8>,
    meta: M,
    now: Instant,
) -> EvalOutcome<M> {
    if pipeline.entry_indices.is_empty() {
        return pass_through(raw, meta);
    }

    let mut start_idx = None;
    for &idx in &pipeline.entry_indices {
        let node = &pipeline.nodes[idx];
        if !node.enabled {
            continue;
        }
        if let CompiledKind::Source {
            direction: src_dir,
            protocol: src_proto,
        } = node.kind
        {
            let dir_ok = src_dir == Direction::Both || src_dir == direction;
            let proto_ok = src_proto == Protocol::Any || src_proto == parsed.protocol;
            if dir_ok && proto_ok {
                start_idx = Some(idx);
                break;
            }
        }
    }

    let Some(entry_idx) = start_idx else {
        return pass_through(raw, meta);
    };

    let stack: Vec<usize> = pipeline.nodes[entry_idx]
        .pass_next
        .iter()
        .copied()
        .rev()
        .collect();
    let max_steps = (pipeline.nodes.len() * 4).clamp(64, 1024);

    eval_from_context(
        pipeline,
        state,
        rng,
        EvalContext {
            direction,
            parsed,
            raw,
            meta,
            total_delay_ms: 0,
            tampered: false,
            duplicated: 0,
            tags: Vec::new(),
            stack,
            steps_left: max_steps,
            now,
        },
    )
}

pub fn flush_expired_reorders<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    now: Instant,
) -> Vec<FlushedReorder<M>> {
    let expired_keys: Vec<String> = state
        .reorder_buffers
        .iter()
        .filter_map(|(key, buf)| {
            if !buf.is_empty() && buf.iter().any(|item| item.deadline <= now) {
                Some(key.clone())
            } else {
                None
            }
        })
        .collect();

    let mut out = Vec::new();
    for key in expired_keys {
        let Some(mut items) = state.reorder_buffers.remove(&key) else {
            continue;
        };
        items.reverse();
        for item in items {
            collect_resumed_reorder(pipeline, state, rng, item, now, &mut out);
        }
    }
    out
}

fn collect_resumed_reorder<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    item: ReorderStashItem<M>,
    now: Instant,
    out: &mut Vec<FlushedReorder<M>>,
) {
    let parsed = item.parsed.clone();
    let direction = item.direction;
    let meta = item.meta.clone();
    let mut outcome = resume_reordered_item(pipeline, state, rng, item, now);
    if outcome.stashed {
        out.append(&mut outcome.flushed);
    } else {
        out.push(FlushedReorder {
            parsed,
            direction,
            meta,
            outcome,
        });
    }
}

struct EvalContext<'a, M> {
    direction: Direction,
    parsed: &'a ParsedPacket,
    raw: Vec<u8>,
    meta: M,
    total_delay_ms: u32,
    tampered: bool,
    duplicated: u32,
    tags: Vec<&'static str>,
    stack: Vec<usize>,
    steps_left: usize,
    now: Instant,
}

fn resume_reordered_item<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    item: ReorderStashItem<M>,
    now: Instant,
) -> EvalOutcome<M> {
    if item.pipeline_gen != pipeline.generation {
        let mut emissions = Vec::new();
        for dup_idx in 0..item.duplicated {
            emissions.push(Emission::Send {
                raw: item.raw.clone(),
                meta: item.meta.clone(),
                delay_ms: item.delay_ms.saturating_add(5 * (dup_idx + 1)),
                is_duplicate: true,
                is_rst: false,
                reverse_direction: false,
            });
        }
        emissions.push(Emission::Send {
            raw: item.raw,
            meta: item.meta,
            delay_ms: item.delay_ms,
            is_duplicate: false,
            is_rst: false,
            reverse_direction: false,
        });
        let action_label = if item.tags.is_empty() {
            "REORDER".to_string()
        } else {
            item.tags.join("+")
        };
        return EvalOutcome {
            emissions,
            action_label,
            delay_ms: item.delay_ms,
            tampered: item.tampered,
            dropped: false,
            duplicated: item.duplicated,
            reset: false,
            intercepted: false,
            stashed: false,
            flushed: Vec::new(),
            dropped_raw: None,
        };
    }

    eval_from_context(
        pipeline,
        state,
        rng,
        EvalContext {
            direction: item.direction,
            parsed: &item.parsed,
            raw: item.raw,
            meta: item.meta,
            total_delay_ms: item.delay_ms,
            tampered: item.tampered,
            duplicated: item.duplicated,
            tags: item.tags,
            stack: item.remaining_stack,
            steps_left: item.steps_left,
            now,
        },
    )
}

fn eval_from_context<M: Clone, R: Rng>(
    pipeline: &CompiledPipeline,
    state: &mut PipelineState<M>,
    rng: &mut R,
    ctx: EvalContext<'_, M>,
) -> EvalOutcome<M> {
    let EvalContext {
        direction,
        parsed,
        mut raw,
        meta,
        mut total_delay_ms,
        mut tampered,
        mut duplicated,
        mut tags,
        mut stack,
        mut steps_left,
        now,
    } = ctx;

    let mut dropped = false;
    let mut reset_triggered = false;
    let mut intercept_max_queue: Option<usize> = None;

    while let Some(idx) = stack.pop() {
        if steps_left == 0 {
            break;
        }
        steps_left -= 1;

        let Some(node) = pipeline.nodes.get(idx) else {
            continue;
        };
        if !node.enabled {
            for &next in node.pass_next.iter().rev() {
                stack.push(next);
            }
            continue;
        }

        let mut follow_pass = true;

        match &node.kind {
            CompiledKind::Source { .. } => {}
            CompiledKind::FilterPort {
                port_min,
                port_max,
                match_src,
                match_dst,
            } => {
                let s_ok =
                    *match_src && parsed.src_port >= *port_min && parsed.src_port <= *port_max;
                let d_ok =
                    *match_dst && parsed.dst_port >= *port_min && parsed.dst_port <= *port_max;
                follow_pass = s_ok || d_ok;
            }
            CompiledKind::FilterLength {
                min_bytes,
                max_bytes,
            } => {
                follow_pass = raw.len() >= *min_bytes && raw.len() <= *max_bytes;
            }
            CompiledKind::FilterPayload { needle } => {
                if needle.is_empty() {
                    follow_pass = true;
                } else {
                    let payload = &raw[parsed.payload_offset.min(raw.len())..];
                    follow_pass = payload.windows(needle.len()).any(|w| w == needle.as_slice());
                }
            }
            CompiledKind::FilterNth { every_n, offset } => {
                let counter = state.nth_counters.entry(node.id.clone()).or_insert(0);
                *counter += 1;
                let n = (*every_n).max(1) as u64;
                let off = (*offset as u64) % n;
                follow_pass = (*counter - 1) % n == off;
            }
            CompiledKind::FilterChance { percent } => {
                let roll: f32 = rng.gen_range(0.0..100.0);
                follow_pass = roll < *percent;
            }
            CompiledKind::ActionDelay { base_ms, jitter_ms } => {
                let jitter = if *jitter_ms > 0 {
                    let j = *jitter_ms as i64;
                    rng.gen_range(-j..=j)
                } else {
                    0
                };
                let added = (*base_ms as i64 + jitter).clamp(0, u32::MAX as i64) as u32;
                total_delay_ms = total_delay_ms.saturating_add(added);
                if added > 0 {
                    push_unique_tag(&mut tags, "DELAY");
                }
            }
            CompiledKind::ActionDrop {
                percent,
                burst_count,
            } => {
                let rem = state.burst_drop_remaining.entry(node.id.clone()).or_insert(0);
                if *rem > 0 {
                    *rem -= 1;
                    dropped = true;
                } else {
                    let roll: f32 = rng.gen_range(0.0..100.0);
                    if roll < *percent {
                        dropped = true;
                        if *burst_count > 1 {
                            *rem = *burst_count - 1;
                        }
                    }
                }
                if dropped {
                    push_unique_tag(&mut tags, "DROP");
                    break;
                }
            }
            CompiledKind::ActionDuplicate { copies, percent } => {
                let roll: f32 = rng.gen_range(0.0..100.0);
                if roll < *percent {
                    duplicated = duplicated.saturating_add(*copies as u32);
                    push_unique_tag(&mut tags, "DUP");
                }
            }
            CompiledKind::ActionReorder {
                window_size,
                max_delay_ms,
            } => {
                let mut next_stack = stack;
                for &next in node.pass_next.iter().rev() {
                    next_stack.push(next);
                }
                push_unique_tag(&mut tags, "REORDER");
                let extra = rng.gen_range(0..=*max_delay_ms);
                let deadline = now + Duration::from_millis(*max_delay_ms as u64);
                let drained = {
                    let buf = state.reorder_buffers.entry(node.id.clone()).or_default();
                    buf.push(ReorderStashItem {
                        raw,
                        meta,
                        parsed: parsed.clone(),
                        direction,
                        delay_ms: total_delay_ms.saturating_add(extra),
                        tampered,
                        duplicated,
                        tags,
                        remaining_stack: next_stack,
                        steps_left,
                        pipeline_gen: pipeline.generation,
                        deadline,
                    });
                    if buf.len() >= *window_size as usize {
                        buf.reverse();
                        std::mem::take(buf)
                    } else {
                        Vec::new()
                    }
                };
                let mut flushed = Vec::with_capacity(drained.len());
                for item in drained {
                    collect_resumed_reorder(pipeline, state, rng, item, now, &mut flushed);
                }
                return EvalOutcome {
                    emissions: Vec::new(),
                    action_label: "REORDER".to_string(),
                    delay_ms: 0,
                    tampered: false,
                    dropped: false,
                    duplicated: 0,
                    reset: false,
                    intercepted: false,
                    stashed: true,
                    flushed,
                    dropped_raw: None,
                };
            }
            CompiledKind::ActionThrottle { bytes_per_sec } => {
                let next_slot = state.throttle_next_slot.entry(node.id.clone()).or_insert(now);
                let tx_secs = (raw.len() as f64) / (*bytes_per_sec).max(1.0);
                let tx_dur = Duration::from_secs_f64(tx_secs);
                if *next_slot > now {
                    let wait = *next_slot - now;
                    if wait > Duration::from_millis(MAX_THROTTLE_WAIT_MS) {
                        dropped = true;
                        push_unique_tag(&mut tags, "THROTTLE");
                        push_unique_tag(&mut tags, "DROP");
                        break;
                    }
                    total_delay_ms = total_delay_ms.saturating_add(wait.as_millis() as u32);
                    *next_slot += tx_dur;
                } else {
                    *next_slot = now + tx_dur;
                }
                push_unique_tag(&mut tags, "THROTTLE");
            }
            CompiledKind::ActionTamper {
                find,
                replace,
                bit_flip_percent,
            } => {
                let payload_start = parsed.payload_offset.min(raw.len());
                let mut changed = false;
                if !find.is_empty()
                    && payload_start < raw.len()
                    && replace_bytes_in_place(&mut raw[payload_start..], find, replace)
                {
                    changed = true;
                }
                if *bit_flip_percent > 0.0 && payload_start < raw.len() {
                    let roll: f32 = rng.gen_range(0.0..100.0);
                    if roll < *bit_flip_percent {
                        let pos = rng.gen_range(payload_start..raw.len());
                        let bit = 1u8 << rng.gen_range(0..8);
                        raw[pos] ^= bit;
                        changed = true;
                    }
                }
                if changed {
                    recalculate_checksums(&mut raw);
                    tampered = true;
                    push_unique_tag(&mut tags, "TAMPER");
                }
            }
            CompiledKind::ActionReset { percent } => {
                if parsed.protocol == Protocol::Tcp {
                    let roll: f32 = rng.gen_range(0.0..100.0);
                    if roll < *percent {
                        reset_triggered = true;
                        push_unique_tag(&mut tags, "RST");
                        break;
                    }
                }
            }
            CompiledKind::ActionIntercept { max_queue } => {
                intercept_max_queue = Some(*max_queue);
                push_unique_tag(&mut tags, "INTERCEPT");
                break;
            }
        }

        let next_list = if follow_pass {
            &node.pass_next
        } else {
            &node.reject_next
        };
        for &next in next_list.iter().rev() {
            stack.push(next);
        }
    }

    let mut emissions = Vec::new();
    let intercepted = intercept_max_queue.is_some();
    let mut dropped_raw = None;

    if dropped {
        dropped_raw = Some(raw);
    } else if reset_triggered {
        if let Some(pair) = build_tcp_rst_pair(&raw) {
            emissions.push(Emission::Send {
                raw: pair.forward,
                meta: meta.clone(),
                delay_ms: 0,
                is_duplicate: false,
                is_rst: true,
                reverse_direction: false,
            });
            emissions.push(Emission::Send {
                raw: pair.reverse,
                meta,
                delay_ms: 0,
                is_duplicate: false,
                is_rst: true,
                reverse_direction: true,
            });
        } else {
            reset_triggered = false;
            tags.retain(|&t| t != "RST");
            emissions.push(Emission::Send {
                raw,
                meta,
                delay_ms: total_delay_ms,
                is_duplicate: false,
                is_rst: false,
                reverse_direction: false,
            });
        }
    } else if let Some(max_queue) = intercept_max_queue {
        emissions.push(Emission::HoldForIntercept {
            raw,
            meta,
            max_queue,
        });
    } else {
        for dup_idx in 0..duplicated {
            emissions.push(Emission::Send {
                raw: raw.clone(),
                meta: meta.clone(),
                delay_ms: total_delay_ms.saturating_add(5 * (dup_idx + 1)),
                is_duplicate: true,
                is_rst: false,
                reverse_direction: false,
            });
        }
        emissions.push(Emission::Send {
            raw,
            meta,
            delay_ms: total_delay_ms,
            is_duplicate: false,
            is_rst: false,
            reverse_direction: false,
        });
    }

    let action_label = if tags.is_empty() {
        "PASS".to_string()
    } else {
        tags.join("+")
    };

    EvalOutcome {
        emissions,
        action_label,
        delay_ms: total_delay_ms,
        tampered,
        dropped,
        duplicated,
        reset: reset_triggered,
        intercepted,
        stashed: false,
        flushed: Vec::new(),
        dropped_raw,
    }
}

fn pass_through<M>(raw: Vec<u8>, meta: M) -> EvalOutcome<M> {
    EvalOutcome {
        emissions: vec![Emission::Send {
            raw,
            meta,
            delay_ms: 0,
            is_duplicate: false,
            is_rst: false,
            reverse_direction: false,
        }],
        action_label: "PASS".to_string(),
        delay_ms: 0,
        tampered: false,
        dropped: false,
        duplicated: 0,
        reset: false,
        intercepted: false,
        stashed: false,
        flushed: Vec::new(),
        dropped_raw: None,
    }
}
