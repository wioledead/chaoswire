pub mod compiler;
pub mod evaluator;
pub mod model;
pub mod packet;
pub mod pid_tracker;
pub mod presets;
pub mod runtime;
pub mod windivert;

pub use model::*;
pub use pid_tracker::{is_process_elevated, list_processes, resolve_target_pids};
pub use presets::built_in_presets;
pub use runtime::ChaosEngine;
pub use windivert::WinDivertLib;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::CompiledPipeline;
    use crate::evaluator::{
        evaluate_packet, evaluate_packet_at, flush_expired_reorders, Emission, PipelineState,
    };
    use crate::packet::{
        build_synthetic_ipv4_packet, build_synthetic_ipv6_packet, parse_hex_bytes,
        recalculate_checksums, ParsedPacket,
    };
    use crate::pid_tracker::{
        resolve_descendant_pids, PidTracker, SocketEvent, SocketEventKind, CACHE_ENTRY_TTL,
    };
    use crate::windivert::windivert_addr_to_ip;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    fn make_node(id: &str, kind: NodeKind) -> GraphNode {
        GraphNode {
            id: id.into(),
            label: id.into(),
            position: Position { x: 0.0, y: 0.0 },
            enabled: true,
            kind,
        }
    }

    fn make_edge(id: &str, src: &str, dst: &str, handle: Option<&str>) -> GraphEdge {
        GraphEdge {
            id: id.into(),
            source: src.into(),
            target: dst.into(),
            source_handle: handle.map(Into::into),
            target_handle: None,
        }
    }

    #[test]
    fn udp_split_preset_delays_every_third_and_tampers_rest() {
        let preset = built_in_presets()
            .into_iter()
            .find(|p| p.id == "udp-nth-split")
            .unwrap();
        let compiled = CompiledPipeline::compile(&preset.graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(42);

        let mut payload = vec![0xAA; 110];
        payload[4] = 0x1A;
        payload[5] = 0x2B;

        let mut delayed_count = 0;
        let mut tampered_count = 0;

        for _ in 0..6 {
            let raw = build_synthetic_ipv4_packet(
                Protocol::Udp,
                [10, 0, 0, 2],
                50000,
                [10, 0, 0, 1],
                7777,
                &payload,
            );
            let parsed = ParsedPacket::parse(&raw).unwrap();
            let outcome = evaluate_packet(
                &compiled,
                &mut state,
                &mut rng,
                Direction::Outbound,
                &parsed,
                raw,
                (),
            );
            if outcome.delay_ms > 0 {
                delayed_count += 1;
            }
            if outcome.tampered {
                tampered_count += 1;
                if let Emission::Send { raw: out_raw, .. } = &outcome.emissions[0] {
                    let out_payload = &out_raw[parsed.payload_offset..];
                    assert_eq!(&out_payload[4..6], &[0xFF, 0x00]);
                }
            }
        }

        assert_eq!(delayed_count, 2);
        assert_eq!(tampered_count, 4);
    }

    #[test]
    fn pattern_reset_builds_valid_bidirectional_tcp_rst() {
        let preset = built_in_presets()
            .into_iter()
            .find(|p| p.id == "pattern-reset")
            .unwrap();
        let compiled = CompiledPipeline::compile(&preset.graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(7);

        let raw = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [192, 168, 1, 5],
            52000,
            [93, 184, 216, 34],
            443,
            b"POST /AUTH HTTP/1.1",
        );
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let outcome = evaluate_packet(
            &compiled,
            &mut state,
            &mut rng,
            Direction::Outbound,
            &parsed,
            raw,
            (),
        );
        assert!(outcome.reset);
        assert_eq!(outcome.emissions.len(), 2);

        if let Emission::Send {
            raw: fwd_raw,
            is_rst,
            reverse_direction,
            ..
        } = &outcome.emissions[0]
        {
            assert!(*is_rst);
            assert!(!*reverse_direction);
            let fwd_parsed = ParsedPacket::parse(fwd_raw).unwrap();
            assert_eq!(fwd_parsed.tcp_flags & 0x04, 0x04);
            assert_eq!(fwd_parsed.src_port, 52000);
            assert_eq!(fwd_parsed.dst_port, 443);
        } else {
            panic!("Expected forward RST Send emission");
        }

        if let Emission::Send {
            raw: rev_raw,
            is_rst,
            reverse_direction,
            ..
        } = &outcome.emissions[1]
        {
            assert!(*is_rst);
            assert!(*reverse_direction);
            let rev_parsed = ParsedPacket::parse(rev_raw).unwrap();
            assert_eq!(rev_parsed.tcp_flags & 0x04, 0x04);
            assert_eq!(rev_parsed.src_port, 443);
            assert_eq!(rev_parsed.dst_port, 52000);
            assert_eq!(rev_parsed.src_ip, parsed.dst_ip);
            assert_eq!(rev_parsed.dst_ip, parsed.src_ip);
        } else {
            panic!("Expected reverse RST Send emission");
        }
    }

    #[test]
    fn ipv6_tcp_reset_builds_bidirectional_rst() {
        let preset = built_in_presets()
            .into_iter()
            .find(|p| p.id == "pattern-reset")
            .unwrap();
        let compiled = CompiledPipeline::compile(&preset.graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(11);

        let src_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let raw = build_synthetic_ipv6_packet(
            Protocol::Tcp,
            src_ip,
            51234,
            dst_ip,
            443,
            b"GET /AUTH HTTP/1.1",
        );
        let parsed = ParsedPacket::parse(&raw).unwrap();
        assert!(parsed.is_ipv6);
        assert_eq!(parsed.protocol, Protocol::Tcp);

        let outcome = evaluate_packet(
            &compiled,
            &mut state,
            &mut rng,
            Direction::Outbound,
            &parsed,
            raw,
            (),
        );
        assert!(outcome.reset);
        assert_eq!(outcome.emissions.len(), 2);
        if let Emission::Send {
            raw: rev_raw,
            is_rst,
            reverse_direction,
            ..
        } = &outcome.emissions[1]
        {
            assert!(*is_rst);
            assert!(*reverse_direction);
            let rev_parsed = ParsedPacket::parse(rev_raw).unwrap();
            assert!(rev_parsed.is_ipv6);
            assert_eq!(rev_parsed.tcp_flags & 0x04, 0x04);
            assert_eq!(rev_parsed.src_port, 443);
            assert_eq!(rev_parsed.dst_port, 51234);
            assert_eq!(rev_parsed.src_ip, parsed.dst_ip);
            assert_eq!(rev_parsed.dst_ip, parsed.src_ip);
        } else {
            panic!("Expected IPv6 reverse RST");
        }
    }

    #[test]
    fn ipv4_fragments_do_not_parse_fake_l4_or_corrupt_payload() {
        let mut frag = build_synthetic_ipv4_packet(
            Protocol::Udp,
            [10, 0, 0, 1],
            1234,
            [10, 0, 0, 2],
            5678,
            b"FRAGMENT_PAYLOAD_DATA",
        );
        frag[6] = 0x00;
        frag[7] = 0x0A;
        let payload_before = frag[20..].to_vec();

        let parsed = ParsedPacket::parse(&frag).unwrap();
        assert_eq!(parsed.protocol, Protocol::Any);
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert_eq!(parsed.l4_offset, 20);
        assert_eq!(parsed.payload_offset, 20);

        recalculate_checksums(&mut frag);
        assert_eq!(&frag[20..], payload_before.as_slice());

        let mut first_frag = build_synthetic_ipv4_packet(
            Protocol::Udp,
            [10, 0, 0, 1],
            1234,
            [10, 0, 0, 2],
            5678,
            b"FIRST_FRAGMENT_DATA",
        );
        first_frag[6] = 0x20;
        first_frag[7] = 0x00;
        first_frag[26] = 0xDE;
        first_frag[27] = 0xAD;
        recalculate_checksums(&mut first_frag);
        assert_eq!(&first_frag[26..28], &[0xDE, 0xAD]);
    }

    #[test]
    fn reorder_flushes_on_window_and_executes_downstream_nodes() {
        let graph = NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node(
                    "reorder",
                    NodeKind::ActionReorder {
                        window_size: 3,
                        max_delay_ms: 100,
                    },
                ),
                make_node(
                    "dup",
                    NodeKind::ActionDuplicate {
                        copies: 1,
                        percent: 100.0,
                    },
                ),
                make_node(
                    "lag",
                    NodeKind::ActionDelay {
                        base_ms: 50,
                        jitter_ms: 0,
                    },
                ),
            ],
            edges: vec![
                make_edge("e1", "src", "reorder", Some("out")),
                make_edge("e2", "reorder", "dup", Some("out")),
                make_edge("e3", "dup", "lag", Some("out")),
            ],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<u32>::default();
        let mut rng = StdRng::seed_from_u64(5);
        let t0 = Instant::now();

        for i in 1..=2u32 {
            let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, b"pkt");
            let parsed = ParsedPacket::parse(&raw).unwrap();
            let out = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, i, t0);
            assert!(out.stashed);
            assert!(out.emissions.is_empty());
            assert!(out.flushed.is_empty());
        }

        let raw3 = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, b"pkt");
        let parsed3 = ParsedPacket::parse(&raw3).unwrap();
        let out3 = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed3, raw3, 3, t0);

        assert!(out3.stashed);
        assert!(out3.emissions.is_empty());
        assert_eq!(out3.flushed.len(), 3);
        let non_dup_metas: Vec<u32> = out3
            .flushed
            .iter()
            .map(|f| {
                assert!(!f.outcome.stashed);
                assert_eq!(f.outcome.duplicated, 1);
                assert_eq!(f.outcome.emissions.len(), 2);
                assert!(f.outcome.delay_ms >= 50, "Downstream Delay(50ms) must run after Reorder");
                let mut found = None;
                for e in &f.outcome.emissions {
                    if let Emission::Send {
                        meta,
                        is_duplicate: false,
                        delay_ms,
                        ..
                    } = e
                    {
                        assert!(*delay_ms >= 50);
                        found = Some(*meta);
                    }
                }
                let meta = found.expect("Missing primary Send emission");
                assert_eq!(f.meta, meta);
                meta
            })
            .collect();
        assert_eq!(non_dup_metas, vec![3, 2, 1]);
    }

    #[test]
    fn chained_reorder_nodes_preserve_per_packet_outcomes() {
        let graph = NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node(
                    "r1",
                    NodeKind::ActionReorder {
                        window_size: 2,
                        max_delay_ms: 50,
                    },
                ),
                make_node(
                    "r2",
                    NodeKind::ActionReorder {
                        window_size: 2,
                        max_delay_ms: 50,
                    },
                ),
                make_node(
                    "tamper",
                    NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF 00".into(),
                        bit_flip_percent: 0.0,
                    },
                ),
            ],
            edges: vec![
                make_edge("e1", "src", "r1", Some("out")),
                make_edge("e2", "r1", "r2", Some("out")),
                make_edge("e3", "r2", "tamper", Some("out")),
            ],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<u32>::default();
        let mut rng = StdRng::seed_from_u64(13);
        let t0 = Instant::now();

        let raw1 = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1001, [2, 2, 2, 2], 2000, &[0x1A, 0x2B]);
        let parsed1 = ParsedPacket::parse(&raw1).unwrap();
        let out1 = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed1, raw1, 1, t0);
        assert!(out1.stashed);
        assert!(out1.flushed.is_empty());

        let raw2 = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1002, [2, 2, 2, 2], 2000, &[0x1A, 0x2B]);
        let parsed2 = ParsedPacket::parse(&raw2).unwrap();
        let out2 = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed2, raw2, 2, t0);
        assert!(out2.stashed);
        assert_eq!(out2.flushed.len(), 2);
        let metas: Vec<u32> = out2.flushed.iter().map(|f| f.meta).collect();
        assert_eq!(metas, vec![1, 2]);
        assert!(out2.flushed.iter().all(|f| f.outcome.tampered));
        assert!(!state.has_pending_reorders());
    }

    #[test]
    fn reorder_timeout_flushes_partial_window_with_downstream_tamper() {
        let graph = NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node(
                    "reorder",
                    NodeKind::ActionReorder {
                        window_size: 4,
                        max_delay_ms: 150,
                    },
                ),
                make_node(
                    "tamper",
                    NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF 00".into(),
                        bit_flip_percent: 0.0,
                    },
                ),
            ],
            edges: vec![
                make_edge("e1", "src", "reorder", Some("out")),
                make_edge("e2", "reorder", "tamper", Some("out")),
            ],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<u32>::default();
        let mut rng = StdRng::seed_from_u64(9);
        let t0 = Instant::now();

        let raw = build_synthetic_ipv4_packet(
            Protocol::Udp,
            [10, 0, 0, 1],
            4000,
            [10, 0, 0, 2],
            5000,
            &[0x01, 0x1A, 0x2B, 0x02],
        );
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let out = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, 99, t0);
        assert!(out.emissions.is_empty());
        assert!(state.has_pending_reorders());

        let early = flush_expired_reorders(&compiled, &mut state, &mut rng, t0 + Duration::from_millis(100));
        assert!(early.is_empty());
        assert!(state.has_pending_reorders());

        let flushed = flush_expired_reorders(&compiled, &mut state, &mut rng, t0 + Duration::from_millis(160));
        assert_eq!(flushed.len(), 1);
        assert!(!state.has_pending_reorders());
        assert!(flushed[0].outcome.tampered);
        if let Emission::Send { raw: out_raw, meta, .. } = &flushed[0].outcome.emissions[0] {
            assert_eq!(*meta, 99);
            assert_eq!(&out_raw[parsed.payload_offset..], &[0x01, 0xFF, 0x00, 0x02]);
        } else {
            panic!("Expected Send emission from reorder timeout");
        }
    }

    #[test]
    fn reorder_hot_reload_fails_open_safely() {
        let g1 = NodeGraph {
            nodes: vec![
                make_node("src", NodeKind::Source { direction: Direction::Both, protocol: Protocol::Udp }),
                make_node("reorder", NodeKind::ActionReorder { window_size: 4, max_delay_ms: 50 }),
                make_node("delay", NodeKind::ActionDelay { base_ms: 10, jitter_ms: 0 }),
            ],
            edges: vec![
                make_edge("e1", "src", "reorder", Some("out")),
                make_edge("e2", "reorder", "delay", Some("out")),
            ],
        };
        let p1 = CompiledPipeline::compile(&g1).unwrap();
        let p2 = CompiledPipeline::compile(&NodeGraph::default()).unwrap();
        let mut state = PipelineState::<u32>::default();
        let mut rng = StdRng::seed_from_u64(2);
        let t0 = Instant::now();

        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, b"abc");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let _ = evaluate_packet_at(&p1, &mut state, &mut rng, Direction::Outbound, &parsed, raw, 7, t0);

        let flushed = flush_expired_reorders(&p2, &mut state, &mut rng, t0 + Duration::from_millis(100));
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].outcome.emissions.len(), 1);
    }

    #[test]
    fn throttle_tail_drops_when_queue_budget_exceeded() {
        let graph = NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node("thr", NodeKind::ActionThrottle { kbps: 8 }),
            ],
            edges: vec![make_edge("e1", "src", "thr", Some("out"))],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(3);
        let t0 = Instant::now();

        let payload = vec![0x55; 472];
        let mut accepted = 0;
        let mut dropped = 0;
        for _ in 0..10 {
            let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, &payload);
            let parsed = ParsedPacket::parse(&raw).unwrap();
            let out = evaluate_packet_at(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, (), t0);
            if out.dropped {
                dropped += 1;
                assert!(out.emissions.is_empty());
                assert_eq!(out.action_label, "THROTTLE+DROP");
            } else {
                accepted += 1;
                assert_eq!(out.emissions.len(), 1);
            }
        }
        assert_eq!(accepted, 5);
        assert_eq!(dropped, 5);

        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, &payload);
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let later = evaluate_packet_at(
            &compiled,
            &mut state,
            &mut rng,
            Direction::Outbound,
            &parsed,
            raw,
            (),
            t0 + Duration::from_millis(1000),
        );
        assert!(!later.dropped);
        assert_eq!(later.delay_ms, 1500);
    }

    #[test]
    fn drop_burst_drops_consecutive_packets() {
        let make_drop_graph = |percent: f32| NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node(
                    "drop_node",
                    NodeKind::ActionDrop {
                        percent,
                        burst_count: 3,
                    },
                ),
            ],
            edges: vec![make_edge("e1", "src", "drop_node", Some("out"))],
        };
        let compiled_trigger = CompiledPipeline::compile(&make_drop_graph(100.0)).unwrap();
        let compiled_zero = CompiledPipeline::compile(&make_drop_graph(0.0)).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(1);

        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, b"hi");
        let parsed = ParsedPacket::parse(&raw).unwrap();

        assert!(evaluate_packet(&compiled_trigger, &mut state, &mut rng, Direction::Outbound, &parsed, raw.clone(), ()).dropped);
        assert!(evaluate_packet(&compiled_zero, &mut state, &mut rng, Direction::Outbound, &parsed, raw.clone(), ()).dropped);
        assert!(evaluate_packet(&compiled_zero, &mut state, &mut rng, Direction::Outbound, &parsed, raw.clone(), ()).dropped);
        assert!(!evaluate_packet(&compiled_zero, &mut state, &mut rng, Direction::Outbound, &parsed, raw, ()).dropped);
    }

    #[test]
    fn compiler_validates_duplicate_ids_tamper_lengths_and_delay_overflow() {
        let dup_graph = NodeGraph {
            nodes: vec![
                make_node("dup", NodeKind::Source { direction: Direction::Both, protocol: Protocol::Any }),
                make_node("dup", NodeKind::ActionDelay { base_ms: 10, jitter_ms: 0 }),
            ],
            edges: vec![],
        };
        assert!(CompiledPipeline::compile(&dup_graph).unwrap_err().contains("Duplicate node id"));

        let bad_tamper = NodeGraph {
            nodes: vec![
                make_node("src", NodeKind::Source { direction: Direction::Both, protocol: Protocol::Any }),
                make_node(
                    "t",
                    NodeKind::ActionTamper {
                        find_hex: "1A 2B".into(),
                        replace_hex: "FF".into(),
                        bit_flip_percent: 0.0,
                    },
                ),
            ],
            edges: vec![make_edge("e1", "src", "t", Some("out"))],
        };
        assert!(CompiledPipeline::compile(&bad_tamper).unwrap_err().contains("equal byte length"));

        let huge_delay = NodeGraph {
            nodes: vec![
                make_node("src", NodeKind::Source { direction: Direction::Both, protocol: Protocol::Any }),
                make_node("d", NodeKind::ActionDelay { base_ms: u32::MAX, jitter_ms: u32::MAX }),
            ],
            edges: vec![make_edge("e1", "src", "d", Some("out"))],
        };
        let compiled = CompiledPipeline::compile(&huge_delay).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(42);
        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, b"test");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let outcome = evaluate_packet(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, ());
        assert!(outcome.delay_ms <= 120_000);
    }

    #[test]
    fn non_adjacent_tags_are_deduplicated() {
        let graph = NodeGraph {
            nodes: vec![
                make_node("src", NodeKind::Source { direction: Direction::Both, protocol: Protocol::Udp }),
                make_node("d1", NodeKind::ActionDelay { base_ms: 10, jitter_ms: 0 }),
                make_node(
                    "t",
                    NodeKind::ActionTamper {
                        find_hex: "AA".into(),
                        replace_hex: "BB".into(),
                        bit_flip_percent: 0.0,
                    },
                ),
                make_node("d2", NodeKind::ActionDelay { base_ms: 20, jitter_ms: 0 }),
            ],
            edges: vec![
                make_edge("e1", "src", "d1", Some("out")),
                make_edge("e2", "d1", "t", Some("out")),
                make_edge("e3", "t", "d2", Some("out")),
            ],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(1);
        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [2, 2, 2, 2], 2000, &[0xAA, 0x11]);
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let out = evaluate_packet(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, ());
        assert_eq!(out.action_label, "DELAY+TAMPER");
        assert_eq!(out.delay_ms, 30);
    }

    #[test]
    fn pid_tracker_close_evicts_local_port_and_respects_ttl() {
        let tracker = PidTracker::new_empty();
        let t0 = Instant::now();
        let ip_local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_remote = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let raw = build_synthetic_ipv4_packet(Protocol::Tcp, [10, 0, 0, 1], 50000, [10, 0, 0, 2], 443, b"a");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let raw_other_remote = build_synthetic_ipv4_packet(Protocol::Tcp, [10, 0, 0, 1], 50000, [10, 0, 0, 2], 80, b"a");
        let parsed_other = ParsedPacket::parse(&raw_other_remote).unwrap();

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: ip_local,
                local_port: 50000,
                remote_ip: ip_remote,
                remote_port: 443,
                pid: 100,
                kind: SocketEventKind::ConnectOrAccept,
            },
            t0,
        );
        assert_eq!(tracker.resolve_packet_pid_at(&parsed, Direction::Outbound, t0), Some(100));
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_other, Direction::Outbound, t0), None);

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: ip_local,
                local_port: 50000,
                remote_ip: ip_remote,
                remote_port: 443,
                pid: 100,
                kind: SocketEventKind::Close,
            },
            t0,
        );
        assert_eq!(tracker.resolve_packet_pid_at(&parsed, Direction::Outbound, t0), None);

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Udp,
                local_ip: ip_local,
                local_port: 7777,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 200,
                kind: SocketEventKind::Bind,
            },
            t0,
        );
        let raw_udp = build_synthetic_ipv4_packet(Protocol::Udp, [10, 0, 0, 1], 7777, [10, 0, 0, 2], 9999, b"b");
        let parsed_udp = ParsedPacket::parse(&raw_udp).unwrap();
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_udp, Direction::Outbound, t0), Some(200));

        assert_eq!(
            tracker.resolve_packet_pid_at(
                &parsed_udp,
                Direction::Outbound,
                t0 + CACHE_ENTRY_TTL + Duration::from_secs(1),
            ),
            None
        );

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Udp,
                local_ip: ip_local,
                local_port: 7777,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 200,
                kind: SocketEventKind::Close,
            },
            t0,
        );
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_udp, Direction::Outbound, t0), None);
    }

    #[test]
    fn pid_tracker_tcp_listen_and_ip_keys_prevent_port_collisions() {
        let tracker = PidTracker::new_empty();
        let t0 = Instant::now();

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 100,
                kind: SocketEventKind::Listen,
            },
            t0,
        );
        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                pid: 150,
                kind: SocketEventKind::Listen,
            },
            t0,
        );
        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                remote_port: 443,
                pid: 200,
                kind: SocketEventKind::ConnectOrAccept,
            },
            t0,
        );

        let client_pkt = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [192, 168, 1, 5],
            8080,
            [203, 0, 113, 10],
            443,
            b"hi",
        );
        let parsed_client = ParsedPacket::parse(&client_pkt).unwrap();
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_client, Direction::Outbound, t0), Some(200));

        let lo_pkt = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [127, 0, 0, 1],
            55555,
            [127, 0, 0, 1],
            8080,
            b"hi",
        );
        let parsed_lo = ParsedPacket::parse(&lo_pkt).unwrap();
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_lo, Direction::Inbound, t0), Some(150));

        let lan_pkt = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [10, 0, 0, 9],
            61000,
            [10, 0, 0, 5],
            8080,
            b"hi",
        );
        let parsed_lan = ParsedPacket::parse(&lan_pkt).unwrap();
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_lan, Direction::Inbound, t0), Some(100));

        tracker.record_socket_event_at(
            SocketEvent {
                protocol: Protocol::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                remote_port: 443,
                pid: 200,
                kind: SocketEventKind::Close,
            },
            t0,
        );
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_lan, Direction::Inbound, t0), Some(100));
        assert_eq!(tracker.resolve_packet_pid_at(&parsed_lo, Direction::Inbound, t0), Some(150));
    }

    #[test]
    fn windivert_addr_conversion_handles_ipv4_mapped_and_ipv6() {
        assert_eq!(
            windivert_addr_to_ip([0xC0A8_012A, 0x0000_FFFF, 0, 0], false),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))
        );
        assert_eq!(
            windivert_addr_to_ip([0xC0A8_012A, 0x0000_FFFF, 0, 0], true),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))
        );
        assert_eq!(
            windivert_addr_to_ip([0, 0, 0, 0], false),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            windivert_addr_to_ip([0, 0, 0, 0], true),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
        assert_eq!(
            windivert_addr_to_ip([1, 0, 0, 0x2001_0DB8], true),
            IpAddr::V6("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            windivert_addr_to_ip([1, 0, 0, 0], true),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn ipv6_extension_headers_and_fragments_parse_and_checksum_correctly() {
        let src_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        let payload = b"TEST";
        let udp_len = (8 + payload.len()) as u16;
        let ipv6_payload_len = (8 + 8 + udp_len as usize) as u16;
        let mut ext_pkt = vec![0u8; 40 + ipv6_payload_len as usize];
        ext_pkt[0] = 0x60;
        ext_pkt[4..6].copy_from_slice(&ipv6_payload_len.to_be_bytes());
        ext_pkt[6] = 0;
        ext_pkt[7] = 64;
        ext_pkt[8..24].copy_from_slice(&src_ip);
        ext_pkt[24..40].copy_from_slice(&dst_ip);
        ext_pkt[40] = 60;
        ext_pkt[41] = 0;
        ext_pkt[48] = 17;
        ext_pkt[49] = 0;
        ext_pkt[56..58].copy_from_slice(&50000u16.to_be_bytes());
        ext_pkt[58..60].copy_from_slice(&7777u16.to_be_bytes());
        ext_pkt[60..62].copy_from_slice(&udp_len.to_be_bytes());
        ext_pkt[64..68].copy_from_slice(payload);

        let parsed = ParsedPacket::parse(&ext_pkt).unwrap();
        assert!(parsed.is_ipv6);
        assert_eq!(parsed.protocol, Protocol::Udp);
        assert_eq!(parsed.src_port, 50000);
        assert_eq!(parsed.dst_port, 7777);
        assert_eq!(parsed.l4_offset, 56);
        assert_eq!(parsed.payload_offset, 64);

        let verify_ipv6_udp_csum = |pkt: &[u8], l4_off: usize| -> u16 {
            let l4 = &pkt[l4_off..];
            let mut sum = 0u32;
            let add_bytes = |s: &mut u32, data: &[u8]| {
                for chunk in data.chunks(2) {
                    let word = if chunk.len() == 2 {
                        u16::from_be_bytes([chunk[0], chunk[1]]) as u32
                    } else {
                        (chunk[0] as u32) << 8
                    };
                    *s += word;
                }
            };
            add_bytes(&mut sum, &pkt[8..24]);
            add_bytes(&mut sum, &pkt[24..40]);
            add_bytes(&mut sum, &(l4.len() as u32).to_be_bytes());
            add_bytes(&mut sum, &[0, 0, 0, 17]);
            add_bytes(&mut sum, l4);
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            sum as u16
        };

        recalculate_checksums(&mut ext_pkt);
        let csum_before = u16::from_be_bytes([ext_pkt[62], ext_pkt[63]]);
        assert_ne!(csum_before, 0);
        assert_eq!(verify_ipv6_udp_csum(&ext_pkt, 56), 0xFFFF);
        ext_pkt[64] = b'X';
        recalculate_checksums(&mut ext_pkt);
        let csum_after = u16::from_be_bytes([ext_pkt[62], ext_pkt[63]]);
        assert_ne!(csum_after, csum_before);
        assert_eq!(verify_ipv6_udp_csum(&ext_pkt, 56), 0xFFFF);

        let mut atomic_frag = vec![0u8; 40 + 8 + udp_len as usize];
        atomic_frag[0] = 0x60;
        atomic_frag[4..6].copy_from_slice(&(8 + udp_len).to_be_bytes());
        atomic_frag[6] = 44;
        atomic_frag[7] = 64;
        atomic_frag[8..24].copy_from_slice(&src_ip);
        atomic_frag[24..40].copy_from_slice(&dst_ip);
        atomic_frag[40] = 17;
        atomic_frag[42..44].copy_from_slice(&0u16.to_be_bytes());
        atomic_frag[48..50].copy_from_slice(&1234u16.to_be_bytes());
        atomic_frag[50..52].copy_from_slice(&7777u16.to_be_bytes());
        atomic_frag[52..54].copy_from_slice(&udp_len.to_be_bytes());
        atomic_frag[56..60].copy_from_slice(payload);

        recalculate_checksums(&mut atomic_frag);
        assert_ne!(&atomic_frag[54..56], &[0, 0]);
        assert_eq!(verify_ipv6_udp_csum(&atomic_frag, 48), 0xFFFF);

        let mut first_frag = atomic_frag.clone();
        first_frag[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
        first_frag[54] = 0xDE;
        first_frag[55] = 0xAD;
        recalculate_checksums(&mut first_frag);
        assert_eq!(&first_frag[54..56], &[0xDE, 0xAD]);

        let mut cont_frag = atomic_frag.clone();
        cont_frag[42..44].copy_from_slice(&(8u16 << 3).to_be_bytes());
        let body_before = cont_frag[48..].to_vec();
        let parsed_cont = ParsedPacket::parse(&cont_frag).unwrap();
        assert_eq!(parsed_cont.protocol, Protocol::Any);
        assert_eq!(parsed_cont.src_port, 0);
        assert_eq!(parsed_cont.dst_port, 0);
        assert_eq!(parsed_cont.l4_offset, 48);
        recalculate_checksums(&mut cont_frag);
        assert_eq!(&cont_frag[48..], body_before.as_slice());
    }

    #[test]
    fn filter_port_respects_match_src_and_match_dst_flags() {
        let make_port_graph = |match_src: bool, match_dst: bool| NodeGraph {
            nodes: vec![
                make_node(
                    "src",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Udp,
                    },
                ),
                make_node(
                    "fp",
                    NodeKind::FilterPort {
                        port_min: 7777,
                        port_max: 7777,
                        match_src,
                        match_dst,
                    },
                ),
                make_node("d", NodeKind::ActionDelay { base_ms: 25, jitter_ms: 0 }),
            ],
            edges: vec![
                make_edge("e1", "src", "fp", Some("out")),
                make_edge("e2", "fp", "d", Some("pass")),
            ],
        };

        let out_raw = build_synthetic_ipv4_packet(Protocol::Udp, [10, 0, 0, 1], 51000, [10, 0, 0, 2], 7777, b"req");
        let out_parsed = ParsedPacket::parse(&out_raw).unwrap();
        let in_raw = build_synthetic_ipv4_packet(Protocol::Udp, [10, 0, 0, 2], 7777, [10, 0, 0, 1], 51000, b"rsp");
        let in_parsed = ParsedPacket::parse(&in_raw).unwrap();

        let both = CompiledPipeline::compile(&make_port_graph(true, true)).unwrap();
        let dst_only = CompiledPipeline::compile(&make_port_graph(false, true)).unwrap();
        let src_only = CompiledPipeline::compile(&make_port_graph(true, false)).unwrap();

        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(1);

        assert_eq!(evaluate_packet(&both, &mut state, &mut rng, Direction::Outbound, &out_parsed, out_raw.clone(), ()).delay_ms, 25);
        assert_eq!(evaluate_packet(&both, &mut state, &mut rng, Direction::Inbound, &in_parsed, in_raw.clone(), ()).delay_ms, 25);

        assert_eq!(evaluate_packet(&dst_only, &mut state, &mut rng, Direction::Outbound, &out_parsed, out_raw.clone(), ()).delay_ms, 25);
        assert_eq!(evaluate_packet(&dst_only, &mut state, &mut rng, Direction::Inbound, &in_parsed, in_raw.clone(), ()).delay_ms, 0);

        assert_eq!(evaluate_packet(&src_only, &mut state, &mut rng, Direction::Outbound, &out_parsed, out_raw, ()).delay_ms, 0);
        assert_eq!(evaluate_packet(&src_only, &mut state, &mut rng, Direction::Inbound, &in_parsed, in_raw, ()).delay_ms, 25);
    }

    #[test]
    fn descendant_pids_rejects_reused_pid_older_than_parent() {
        let procs = vec![
            (100, 1, Some(5000)),
            (200, 100, Some(6000)),
            (300, 200, Some(7000)),
            (400, 100, Some(1000)),
            (500, 400, Some(2000)),
        ];
        assert_eq!(resolve_descendant_pids(100, &procs), vec![100, 200, 300]);
    }

    #[test]
    fn windivert_candidate_paths_are_always_absolute() {
        for path in WinDivertLib::candidate_paths() {
            assert!(
                path.is_absolute(),
                "Candidate DLL path must be absolute to prevent search-order hijacking: {}",
                path.display()
            );
        }
    }

    #[test]
    fn cycle_in_graph_does_not_hang_evaluator() {
        let graph = NodeGraph {
            nodes: vec![
                make_node(
                    "s",
                    NodeKind::Source {
                        direction: Direction::Both,
                        protocol: Protocol::Any,
                    },
                ),
                make_node(
                    "a",
                    NodeKind::FilterLength {
                        min_bytes: 1,
                        max_bytes: 65535,
                    },
                ),
                make_node(
                    "b",
                    NodeKind::FilterLength {
                        min_bytes: 1,
                        max_bytes: 65535,
                    },
                ),
            ],
            edges: vec![
                make_edge("e1", "s", "a", Some("out")),
                make_edge("e2", "a", "b", Some("pass")),
                make_edge("e3", "b", "a", Some("pass")),
            ],
        };
        let compiled = CompiledPipeline::compile(&graph).unwrap();
        let mut state = PipelineState::<()>::default();
        let mut rng = StdRng::seed_from_u64(1);
        let raw = build_synthetic_ipv4_packet(Protocol::Udp, [1, 1, 1, 1], 1000, [8, 8, 8, 8], 53, b"hello");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let outcome = evaluate_packet(&compiled, &mut state, &mut rng, Direction::Outbound, &parsed, raw, ());
        assert_eq!(outcome.emissions.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn pid_tracker_os_tables_resolve_real_local_tcp_and_udp_sockets() {
        use std::net::{TcpListener, TcpStream, UdpSocket};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(srv_addr).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let cli_addr = client.local_addr().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();

        let self_pid = std::process::id();
        let tracker = PidTracker::new();

        let tcp_pkt = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [127, 0, 0, 1],
            cli_addr.port(),
            [127, 0, 0, 1],
            srv_addr.port(),
            b"ping",
        );
        let tcp_parsed = ParsedPacket::parse(&tcp_pkt).unwrap();
        assert_eq!(
            tracker.resolve_packet_pid(&tcp_parsed, Direction::Outbound),
            Some(self_pid)
        );

        let syn_pkt = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [127, 0, 0, 1],
            65123,
            [127, 0, 0, 1],
            srv_addr.port(),
            b"",
        );
        let syn_parsed = ParsedPacket::parse(&syn_pkt).unwrap();
        assert_eq!(
            tracker.resolve_packet_pid(&syn_parsed, Direction::Inbound),
            Some(self_pid)
        );

        let wrong_remote = build_synthetic_ipv4_packet(
            Protocol::Tcp,
            [127, 0, 0, 1],
            cli_addr.port(),
            [127, 0, 0, 1],
            1,
            b"x",
        );
        let wrong_parsed = ParsedPacket::parse(&wrong_remote).unwrap();
        assert_eq!(
            tracker.resolve_packet_pid(&wrong_parsed, Direction::Outbound),
            None
        );

        let udp_pkt = build_synthetic_ipv4_packet(
            Protocol::Udp,
            [127, 0, 0, 1],
            udp_addr.port(),
            [127, 0, 0, 1],
            9999,
            b"udp",
        );
        let udp_parsed = ParsedPacket::parse(&udp_pkt).unwrap();
        assert_eq!(
            tracker.resolve_packet_pid(&udp_parsed, Direction::Outbound),
            Some(self_pid)
        );
    }

    #[test]
    fn hex_parser_handles_prefixes_and_separators() {
        let bytes = parse_hex_bytes("0x1A, 0x2B:FF-00").unwrap();
        assert_eq!(bytes, vec![0x1A, 0x2B, 0xFF, 0x00]);
    }
}
