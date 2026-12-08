use crate::model::{ChaosPreset, Direction, GraphEdge, GraphNode, NodeGraph, NodeKind, Position, Protocol};

fn node(id: &str, label: &str, x: f64, y: f64, kind: NodeKind) -> GraphNode {
    GraphNode {
        id: id.to_string(),
        label: label.to_string(),
        position: Position { x, y },
        enabled: true,
        kind,
    }
}

fn edge(id: &str, source: &str, target: &str, source_handle: Option<&str>) -> GraphEdge {
    GraphEdge {
        id: id.to_string(),
        source: source.to_string(),
        target: target.to_string(),
        source_handle: source_handle.map(|s| s.to_string()),
        target_handle: None,
    }
}

pub fn built_in_presets() -> Vec<ChaosPreset> {
    vec![
        ChaosPreset {
            id: "udp-nth-split".into(),
            name: "UDP Split: Delay 3rd + Tamper Rest".into(),
            summary: "Matches outbound UDP > 100B, delays every 3rd packet by 400ms, tampers 1A2B -> FF00 in the rest.".into(),
            graph: NodeGraph {
                nodes: vec![
                    node("src", "Process Traffic", 40.0, 150.0, NodeKind::Source {
                        direction: Direction::Outbound,
                        protocol: Protocol::Udp,
                    }),
                    node("len", "Packet > 100B", 310.0, 150.0, NodeKind::FilterLength {
                        min_bytes: 100,
                        max_bytes: 65535,
                    }),
                    node("nth", "Every 3rd Packet", 580.0, 150.0, NodeKind::FilterNth {
                        every_n: 3,
                        offset: 0,
                    }),
                    node("delay", "Delay 400ms", 860.0, 70.0, NodeKind::ActionDelay {
                        base_ms: 400,
                        jitter_ms: 45,
                    }),
                    node("tamper", "Replace 1A2B -> FF00", 860.0, 240.0, NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF 00".into(),
                        bit_flip_percent: 0.0,
                    }),
                ],
                edges: vec![
                    edge("e1", "src", "len", Some("out")),
                    edge("e2", "len", "nth", Some("pass")),
                    edge("e3", "nth", "delay", Some("pass")),
                    edge("e4", "nth", "tamper", Some("reject")),
                ],
            },
        },
        ChaosPreset {
            id: "bad-3g".into(),
            name: "Subway 3G (Lag + Loss + Throttle)".into(),
            summary: "Simulates poor mobile reception: 280ms +/-120ms latency, 8% burst packet loss, 256 kbps cap.".into(),
            graph: NodeGraph {
                nodes: vec![
                    node("src", "All Traffic", 40.0, 140.0, NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Any,
                    }),
                    node("delay", "High Jitter Lag", 310.0, 140.0, NodeKind::ActionDelay {
                        base_ms: 280,
                        jitter_ms: 120,
                    }),
                    node("drop", "Burst Drop 8%", 590.0, 140.0, NodeKind::ActionDrop {
                        percent: 8.0,
                        burst_count: 2,
                    }),
                    node("throttle", "Cap 256 kbps", 870.0, 140.0, NodeKind::ActionThrottle {
                        kbps: 256,
                    }),
                ],
                edges: vec![
                    edge("e1", "src", "delay", Some("out")),
                    edge("e2", "delay", "drop", Some("out")),
                    edge("e3", "drop", "throttle", Some("out")),
                ],
            },
        },
        ChaosPreset {
            id: "flaky-wifi".into(),
            name: "Flaky Wi-Fi (Reorder + Duplicate)".into(),
            summary: "Shuffles packet delivery order, duplicates 10% of frames, and adds intermittent jitter spikes.".into(),
            graph: NodeGraph {
                nodes: vec![
                    node("src", "All Traffic", 40.0, 140.0, NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Any,
                    }),
                    node("reorder", "Out-of-Order (4)", 320.0, 140.0, NodeKind::ActionReorder {
                        window_size: 4,
                        max_delay_ms: 180,
                    }),
                    node("dup", "Duplicate 10%", 600.0, 140.0, NodeKind::ActionDuplicate {
                        copies: 1,
                        percent: 10.0,
                    }),
                    node("lag", "Jitter 65ms", 870.0, 140.0, NodeKind::ActionDelay {
                        base_ms: 40,
                        jitter_ms: 65,
                    }),
                ],
                edges: vec![
                    edge("e1", "src", "reorder", Some("out")),
                    edge("e2", "reorder", "dup", Some("out")),
                    edge("e3", "dup", "lag", Some("out")),
                ],
            },
        },
        ChaosPreset {
            id: "pattern-reset".into(),
            name: "Kill Connection on Header Match".into(),
            summary: "Watches outbound TCP payloads for a target signature (e.g. AUTH / POST) and injects an instant TCP RST.".into(),
            graph: NodeGraph {
                nodes: vec![
                    node("src", "Outbound TCP", 40.0, 140.0, NodeKind::Source {
                        direction: Direction::Outbound,
                        protocol: Protocol::Tcp,
                    }),
                    node("match", "Match 'AUTH'", 330.0, 140.0, NodeKind::FilterPayload {
                        pattern: "AUTH".into(),
                        ascii_mode: true,
                    }),
                    node("rst", "Inject TCP RST", 630.0, 140.0, NodeKind::ActionReset {
                        percent: 100.0,
                    }),
                ],
                edges: vec![
                    edge("e1", "src", "match", Some("out")),
                    edge("e2", "match", "rst", Some("pass")),
                ],
            },
        },
        ChaosPreset {
            id: "manual-intercept".into(),
            name: "Manual Intercept & Hex Tamper".into(),
            summary: "Pauses matching packets in the Intercept Queue so you can inspect, edit hex bytes, and forward manually.".into(),
            graph: NodeGraph {
                nodes: vec![
                    node("src", "Outbound Traffic", 40.0, 140.0, NodeKind::Source {
                        direction: Direction::Outbound,
                        protocol: Protocol::Any,
                    }),
                    node("len", "Packet > 48B", 330.0, 140.0, NodeKind::FilterLength {
                        min_bytes: 48,
                        max_bytes: 65535,
                    }),
                    node("pause", "Pause for Manual Edit", 630.0, 140.0, NodeKind::ActionIntercept {
                        max_queue: 24,
                    }),
                ],
                edges: vec![
                    edge("e1", "src", "len", Some("out")),
                    edge("e2", "len", "pause", Some("pass")),
                ],
            },
        },
    ]
}
