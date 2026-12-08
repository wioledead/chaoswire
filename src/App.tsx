import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addEdge,
  Background,
  BackgroundVariant,
  Controls,
  ReactFlow,
  useEdgesState,
  useNodesState,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
} from "@xyflow/react";
import {
  EMPTY_STATS,
  getPresets,
  getStats,
  listProcesses,
  resolveIntercept,
  startEngine,
  stopEngine,
  subscribeTelemetry,
  updateGraph,
} from "./api";
import { ChaosNode, type ChaosNodeData } from "./components/ChaosNode";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { ProcessModal } from "./components/ProcessModal";
import { TopBar } from "./components/TopBar";
import type {
  CaptureMode,
  ChaosPreset,
  EngineStats,
  GraphEdge,
  GraphNode,
  InterceptedPacket,
  NodeGraph,
  NodeKind,
  PacketRecord,
  ProcessInfo,
} from "./types";

const nodeTypes = { chaos: ChaosNode };

interface PaletteEntry {
  label: string;
  color: string;
  createKind: () => NodeKind;
}

const FILTER_PALETTE: PaletteEntry[] = [
  { label: "Port Range", color: "var(--sig-filter)", createKind: () => ({ type: "filter_port", port_min: 7777, port_max: 7777, match_src: true, match_dst: true }) },
  { label: "Packet Length", color: "var(--sig-filter)", createKind: () => ({ type: "filter_length", min_bytes: 100, max_bytes: 65535 }) },
  { label: "Payload Match", color: "var(--sig-filter)", createKind: () => ({ type: "filter_payload", pattern: "AUTH", ascii_mode: true }) },
  { label: "Every N-th", color: "var(--sig-filter)", createKind: () => ({ type: "filter_nth", every_n: 3, offset: 0 }) },
  { label: "Chance %", color: "var(--sig-filter)", createKind: () => ({ type: "filter_chance", percent: 50 }) },
];

const ACTION_PALETTE: PaletteEntry[] = [
  { label: "Delay / Jitter", color: "var(--sig-delay)", createKind: () => ({ type: "action_delay", base_ms: 250, jitter_ms: 40 }) },
  { label: "Drop / Burst Loss", color: "var(--sig-drop)", createKind: () => ({ type: "action_drop", percent: 15, burst_count: 1 }) },
  { label: "Duplicate", color: "var(--sig-delay)", createKind: () => ({ type: "action_duplicate", copies: 1, percent: 20 }) },
  { label: "Out-of-Order", color: "var(--sig-delay)", createKind: () => ({ type: "action_reorder", window_size: 4, max_delay_ms: 150 }) },
  { label: "Throttle Bandwidth", color: "var(--sig-delay)", createKind: () => ({ type: "action_throttle", kbps: 256 }) },
  { label: "Tamper Bytes", color: "var(--sig-tamper)", createKind: () => ({ type: "action_tamper", find_hex: "1A 2B", replace_hex: "FF 00", bit_flip_percent: 0 }) },
  { label: "Inject TCP RST", color: "var(--sig-drop)", createKind: () => ({ type: "action_reset", percent: 100 }) },
  { label: "Pause / Intercept", color: "var(--sig-tamper)", createKind: () => ({ type: "action_intercept", max_queue: 24 }) },
];

function clampInt(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.min(max, Math.max(min, Math.trunc(val)));
}

function clampFloat(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.min(max, Math.max(min, val));
}

function sanitizeKind(kind: NodeKind): NodeKind {
  switch (kind.type) {
    case "source":
      return kind;
    case "filter_port":
      return {
        ...kind,
        port_min: clampInt(kind.port_min, 0, 65535),
        port_max: clampInt(kind.port_max, 0, 65535),
      };
    case "filter_length":
      return {
        ...kind,
        min_bytes: clampInt(kind.min_bytes, 0, 65535),
        max_bytes: clampInt(kind.max_bytes, 0, 65535),
      };
    case "filter_payload":
      return kind;
    case "filter_nth":
      return {
        ...kind,
        every_n: clampInt(kind.every_n, 1, 1000000),
        offset: clampInt(kind.offset, 0, 1000000),
      };
    case "filter_chance":
      return { ...kind, percent: clampFloat(kind.percent, 0, 100) };
    case "action_delay":
      return {
        ...kind,
        base_ms: clampInt(kind.base_ms, 0, 60000),
        jitter_ms: clampInt(kind.jitter_ms, 0, 60000),
      };
    case "action_drop":
      return {
        ...kind,
        percent: clampFloat(kind.percent, 0, 100),
        burst_count: clampInt(kind.burst_count, 1, 10000),
      };
    case "action_duplicate":
      return {
        ...kind,
        copies: clampInt(kind.copies, 1, 5),
        percent: clampFloat(kind.percent, 0, 100),
      };
    case "action_reorder":
      return {
        ...kind,
        window_size: clampInt(kind.window_size, 2, 16),
        max_delay_ms: clampInt(kind.max_delay_ms, 10, 60000),
      };
    case "action_throttle":
      return { ...kind, kbps: clampInt(kind.kbps, 1, 10000000) };
    case "action_tamper":
      return { ...kind, bit_flip_percent: clampFloat(kind.bit_flip_percent, 0, 100) };
    case "action_reset":
      return { ...kind, percent: clampFloat(kind.percent, 0, 100) };
    case "action_intercept":
      return { ...kind, max_queue: clampInt(kind.max_queue, 1, 256) };
  }
}

function serializeGraph(nodes: Node<ChaosNodeData>[], edges: Edge[]): NodeGraph {
  const gNodes: GraphNode[] = nodes.map((n) => ({
    id: n.id,
    label: n.data.label,
    position: { x: n.position.x, y: n.position.y },
    enabled: n.data.enabled,
    kind: sanitizeKind(n.data.kind),
  }));
  const gEdges: GraphEdge[] = edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    source_handle: e.sourceHandle ?? null,
    target_handle: e.targetHandle ?? null,
  }));
  return { nodes: gNodes, edges: gEdges };
}

export function App() {
  const [presets, setPresets] = useState<ChaosPreset[]>([]);
  const [activePresetId, setActivePresetId] = useState<string>("");
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [showProcModal, setShowProcModal] = useState(false);
  const [confirmLiveHost, setConfirmLiveHost] = useState(false);

  const [targetPid, setTargetPid] = useState<number | null>(null);
  const [targetName, setTargetName] = useState<string | null>(null);
  const [includeChildren, setIncludeChildren] = useState(true);
  const [mode, setMode] = useState<CaptureMode>("simulation");

  const [stats, setStats] = useState<EngineStats>(EMPTY_STATS);
  const [packets, setPackets] = useState<PacketRecord[]>([]);
  const [intercepted, setIntercepted] = useState<InterceptedPacket[]>([]);
  const [uiError, setUiError] = useState<string | null>(null);
  const [engineBusy, setEngineBusy] = useState(false);

  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [dockTab, setDockTab] = useState<"log" | "intercept">("log");
  const [selectedLogId, setSelectedLogId] = useState<number | null>(null);
  const [selectedInterceptId, setSelectedInterceptId] = useState<number | null>(null);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node<ChaosNodeData>>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const nextIdRef = useRef(100);
  const runningRef = useRef(false);
  const engineBusyRef = useRef(false);
  const graphInitializedRef = useRef(false);
  runningRef.current = stats.running;

  const clearIdleError = useCallback(() => {
    if (!runningRef.current) {
      setUiError(null);
    }
  }, []);

  const onUpdateKind = useCallback(
    (id: string, kind: NodeKind) => {
      clearIdleError();
      setNodes((curr) =>
        curr.map((n) => (n.id === id ? { ...n, data: { ...n.data, kind } } : n))
      );
    },
    [clearIdleError, setNodes]
  );

  const onToggleEnabled = useCallback(
    (id: string) => {
      clearIdleError();
      setNodes((curr) =>
        curr.map((n) =>
          n.id === id ? { ...n, data: { ...n.data, enabled: !n.data.enabled } } : n
        )
      );
    },
    [clearIdleError, setNodes]
  );

  const onDeleteNode = useCallback(
    (id: string) => {
      clearIdleError();
      setNodes((curr) => curr.filter((n) => n.id !== id));
      setEdges((curr) => curr.filter((e) => e.source !== id && e.target !== id));
    },
    [clearIdleError, setNodes, setEdges]
  );

  const handleNodesChange = useCallback(
    (changes: NodeChange<Node<ChaosNodeData>>[]) => {
      if (changes.some((c) => c.type === "remove")) {
        clearIdleError();
      }
      onNodesChange(changes);
    },
    [clearIdleError, onNodesChange]
  );

  const handleEdgesChange = useCallback(
    (changes: EdgeChange<Edge>[]) => {
      if (changes.some((c) => c.type === "remove")) {
        clearIdleError();
      }
      onEdgesChange(changes);
    },
    [clearIdleError, onEdgesChange]
  );

  const loadGraphIntoCanvas = useCallback(
    (graph: NodeGraph, animated: boolean) => {
      const flowNodes: Node<ChaosNodeData>[] = graph.nodes.map((gn) => ({
        id: gn.id,
        type: "chaos",
        position: gn.position,
        data: {
          label: gn.label,
          enabled: gn.enabled,
          kind: gn.kind,
          onUpdateKind,
          onToggleEnabled,
          onDelete: onDeleteNode,
        },
      }));
      const flowEdges: Edge[] = graph.edges.map((ge) => ({
        id: ge.id,
        source: ge.source,
        target: ge.target,
        sourceHandle: ge.source_handle ?? undefined,
        targetHandle: ge.target_handle ?? undefined,
        animated,
        style:
          ge.source_handle === "reject"
            ? { stroke: "#768092", strokeDasharray: "4 4" }
            : undefined,
      }));
      setNodes(flowNodes);
      setEdges(flowEdges);
    },
    [onUpdateKind, onToggleEnabled, onDeleteNode, setNodes, setEdges]
  );

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let active = true;

    (async () => {
      const [presetsRes, statsRes, procsRes] = await Promise.allSettled([
        getPresets(),
        getStats(),
        listProcesses(),
      ]);
      if (!active) return;

      const bootErrors: string[] = [];
      if (presetsRes.status === "fulfilled") {
        setPresets(presetsRes.value);
        if (presetsRes.value.length > 0) {
          setActivePresetId(presetsRes.value[0].id);
          loadGraphIntoCanvas(presetsRes.value[0].graph, false);
          graphInitializedRef.current = true;
        }
      } else {
        bootErrors.push(`Presets: ${String(presetsRes.reason)}`);
      }

      if (statsRes.status === "fulfilled") {
        setStats(statsRes.value);
      } else {
        bootErrors.push(`Stats: ${String(statsRes.reason)}`);
      }

      if (procsRes.status === "fulfilled") {
        setProcesses(procsRes.value);
      } else {
        bootErrors.push(`Processes: ${String(procsRes.reason)}`);
      }

      if (bootErrors.length > 0) {
        setUiError(bootErrors.join(" | "));
      }

      try {
        const fn = await subscribeTelemetry((batch) => {
          setStats(batch.stats);
          if (batch.intercepted !== null) {
            setIntercepted(batch.intercepted);
          }
          if (batch.packets.length > 0) {
            setPackets((prev) => {
              const merged = [...batch.packets.reverse(), ...prev];
              return merged.slice(0, 300);
            });
          }
        });
        if (!active) {
          fn();
          return;
        }
        unlisten = fn;
      } catch (err) {
        if (active) {
          setUiError(`Telemetry subscription failed: ${String(err)}`);
        }
      }
    })();

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [loadGraphIntoCanvas]);

  useEffect(() => {
    setEdges((curr) =>
      curr.map((e) => ({
        ...e,
        animated: stats.running,
      }))
    );
  }, [stats.running, setEdges]);

  useEffect(() => {
    if (!runningRef.current || !graphInitializedRef.current) return;
    const handle = window.setTimeout(() => {
      const serialized = serializeGraph(nodes, edges);
      updateGraph(serialized)
        .then(() => setUiError(null))
        .catch((err) => setUiError(String(err)));
    }, 120);
    return () => window.clearTimeout(handle);
  }, [nodes, edges]);

  const onConnect = useCallback(
    (conn: Connection) => {
      clearIdleError();
      setEdges((eds) =>
        addEdge(
          {
            ...conn,
            animated: runningRef.current,
            style:
              conn.sourceHandle === "reject"
                ? { stroke: "#768092", strokeDasharray: "4 4" }
                : undefined,
          },
          eds
        )
      );
    },
    [clearIdleError, setEdges]
  );

  const handleAddNode = (entry: PaletteEntry) => {
    clearIdleError();
    const id = `n_${nextIdRef.current++}`;
    const offset = (nextIdRef.current % 6) * 26;
    const newNode: Node<ChaosNodeData> = {
      id,
      type: "chaos",
      position: { x: 340 + offset, y: 120 + offset },
      data: {
        label: entry.label,
        enabled: true,
        kind: entry.createKind(),
        onUpdateKind,
        onToggleEnabled,
        onDelete: onDeleteNode,
      },
    };
    setNodes((curr) => [...curr, newNode]);
  };

  const handleSelectPreset = (presetId: string) => {
    const preset = presets.find((p) => p.id === presetId);
    if (!preset) return;
    clearIdleError();
    setActivePresetId(presetId);
    loadGraphIntoCanvas(preset.graph, stats.running);
    if (preset.id === "manual-intercept") {
      setDockTab("intercept");
      setDockCollapsed(false);
    }
  };

  const executeStart = async () => {
    if (engineBusyRef.current) return;
    engineBusyRef.current = true;
    setEngineBusy(true);
    setUiError(null);
    setConfirmLiveHost(false);
    const graph = serializeGraph(nodes, edges);
    try {
      const nextStats = await startEngine({
        mode,
        target_pid: targetPid,
        target_name: targetName,
        include_children: includeChildren,
        graph,
      });
      setStats(nextStats);
    } catch (err) {
      setUiError(String(err));
    } finally {
      engineBusyRef.current = false;
      setEngineBusy(false);
    }
  };

  const handleStart = async () => {
    if (engineBusyRef.current) return;
    if (mode === "live_win_divert" && targetPid === null) {
      setConfirmLiveHost(true);
      return;
    }
    await executeStart();
  };

  const handlePanicStop = async () => {
    if (engineBusyRef.current) return;
    engineBusyRef.current = true;
    setEngineBusy(true);
    try {
      const nextStats = await stopEngine();
      setStats(nextStats);
      setIntercepted([]);
    } catch (err) {
      setUiError(String(err));
    } finally {
      engineBusyRef.current = false;
      setEngineBusy(false);
    }
  };

  const handleRefreshProcesses = async () => {
    try {
      const procs = await listProcesses();
      setProcesses(procs);
    } catch (err) {
      setUiError(String(err));
    }
  };

  const handleForwardIntercept = async (id: number, editedPayloadHex: string) => {
    await resolveIntercept(id, { action: "forward", edited_payload_hex: editedPayloadHex });
  };

  const handleDropIntercept = async (id: number) => {
    await resolveIntercept(id, { action: "drop" });
  };

  const statusNote = useMemo(() => {
    if (mode === "live_win_divert" && (!stats.windivert_available || !stats.is_elevated)) {
      return !stats.windivert_available
        ? "WinDivert.dll missing — run scripts/fetch-windivert.ps1 or switch to Sandbox Sim."
        : "Live WinDivert requires running ChaosWire as Administrator (or use Sandbox Sim).";
    }
    return null;
  }, [mode, stats.windivert_available, stats.is_elevated]);

  return (
    <div className="app-shell">
      <TopBar
        stats={stats}
        mode={mode}
        onModeChange={setMode}
        targetPid={targetPid}
        targetName={targetName}
        includeChildren={includeChildren}
        onToggleChildren={setIncludeChildren}
        onOpenProcessModal={() => {
          handleRefreshProcesses();
          setShowProcModal(true);
        }}
        presets={presets}
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
        onStart={handleStart}
        onPanicStop={handlePanicStop}
        engineBusy={engineBusy}
      />

      <div className="workspace-body">
        <aside className="node-palette">
          <div>
            <div className="palette-group-title">Filters</div>
            <div className="palette-list">
              {FILTER_PALETTE.map((item) => (
                <button key={item.label} className="palette-item" onClick={() => handleAddNode(item)}>
                  <span className="dot" style={{ background: item.color }} />
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="palette-group-title">Chaos Actions</div>
            <div className="palette-list">
              {ACTION_PALETTE.map((item) => (
                <button key={item.label} className="palette-item" onClick={() => handleAddNode(item)}>
                  <span className="dot" style={{ background: item.color }} />
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          </div>
        </aside>

        <main className="canvas-stage">
          <div className="telemetry-strip mono">
            <div className="stat-cell">
              <span className="dot" style={{ background: stats.running ? "var(--sig-ok)" : "var(--ink-muted)" }} />
              <span className="stat-val">{stats.running ? `${stats.pps} pps` : "Idle"}</span>
            </div>
            <div className="stat-cell">
              <span className="stat-label">Seen</span>
              <span className="stat-val">{stats.packets_seen}</span>
            </div>
            <div className="stat-cell">
              <span className="stat-label">Dropped</span>
              <span className="stat-val" style={{ color: stats.packets_dropped > 0 ? "var(--sig-drop)" : undefined }}>
                {stats.packets_dropped}
              </span>
            </div>
            <div className="stat-cell">
              <span className="stat-label">Tampered</span>
              <span className="stat-val" style={{ color: stats.packets_tampered > 0 ? "var(--sig-tamper)" : undefined }}>
                {stats.packets_tampered}
              </span>
            </div>
            <div className="stat-cell">
              <span className="stat-label">Avg Delay</span>
              <span className="stat-val" style={{ color: stats.avg_delay_ms > 0 ? "var(--sig-delay)" : undefined }}>
                {Math.round(stats.avg_delay_ms)}ms
              </span>
            </div>
          </div>

          {(uiError || stats.last_error || statusNote) && (
            <div className="error-banner">
              <span>{uiError || stats.last_error || statusNote}</span>
              {uiError && (
                <button className="btn" style={{ height: 24 }} onClick={() => setUiError(null)}>
                  Dismiss
                </button>
              )}
            </div>
          )}

          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={handleNodesChange}
            onEdgesChange={handleEdgesChange}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.22 }}
            proOptions={{ hideAttribution: true }}
          >
            <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#262c37" />
            <Controls />
          </ReactFlow>
        </main>
      </div>

      <InspectorDrawer
        collapsed={dockCollapsed}
        onToggleCollapse={() => setDockCollapsed((c) => !c)}
        activeTab={dockTab}
        onTabChange={setDockTab}
        packets={packets}
        intercepted={intercepted}
        selectedLogId={selectedLogId}
        onSelectLog={setSelectedLogId}
        selectedInterceptId={selectedInterceptId}
        onSelectIntercept={setSelectedInterceptId}
        onClearLogs={() => setPackets([])}
        onForwardIntercept={handleForwardIntercept}
        onDropIntercept={handleDropIntercept}
      />

      {showProcModal && (
        <ProcessModal
          processes={processes}
          selectedPid={targetPid}
          onSelect={(proc) => {
            setTargetPid(proc ? proc.pid : null);
            setTargetName(proc ? proc.name : null);
          }}
          onRefresh={handleRefreshProcesses}
          onClose={() => setShowProcModal(false)}
        />
      )}

      {confirmLiveHost && (
        <div className="modal-backdrop" onClick={() => setConfirmLiveHost(false)}>
          <div className="modal-card" style={{ maxWidth: 440 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div style={{ fontWeight: 600, fontSize: 14 }}>Confirm host-wide Live WinDivert</div>
            </div>
            <div style={{ padding: "14px 16px", fontSize: 13, lineHeight: 1.5, color: "var(--ink-secondary)" }}>
              No target process is selected. Starting in <strong>Live WinDivert</strong> mode will apply
              your chaos graph to all non-loopback host network traffic.
              <div style={{ marginTop: 8, fontSize: 12, color: "var(--ink-muted)" }}>
                Select a specific process first if you only want to disrupt one application, or press{" "}
                <strong>Panic Stop</strong> at any time to restore traffic immediately.
              </div>
            </div>
            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: 8,
                padding: "10px 14px",
                borderTop: "1px solid var(--border-hair)",
              }}
            >
              <button className="btn" disabled={engineBusy} onClick={() => setConfirmLiveHost(false)}>
                Cancel
              </button>
              <button className="btn btn-panic" disabled={engineBusy} onClick={executeStart}>
                Start Live (All Host)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
