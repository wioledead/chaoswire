import { ChevronDown, ChevronUp, PauseCircle, Terminal, Trash2 } from "lucide-react";
import type { InterceptedPacket, PacketRecord } from "../types";
import { HexInspector } from "./HexEditor";

interface InspectorDrawerProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  activeTab: "log" | "intercept";
  onTabChange: (tab: "log" | "intercept") => void;
  packets: PacketRecord[];
  intercepted: InterceptedPacket[];
  selectedLogId: number | null;
  onSelectLog: (id: number) => void;
  selectedInterceptId: number | null;
  onSelectIntercept: (id: number) => void;
  onClearLogs: () => void;
  onForwardIntercept: (id: number, editedPayloadHex: string) => Promise<void>;
  onDropIntercept: (id: number) => Promise<void>;
}

function tagClass(action: string): string {
  if (action.includes("DROP") || action.includes("RST")) return "action-tag tag-drop";
  if (action.includes("TAMPER") || action.includes("INTERCEPT")) return "action-tag tag-tamper";
  if (action.includes("DELAY") || action.includes("THROTTLE") || action.includes("REORDER") || action.includes("DUP")) {
    return "action-tag tag-delay";
  }
  return "action-tag tag-pass";
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function InspectorDrawer({
  collapsed,
  onToggleCollapse,
  activeTab,
  onTabChange,
  packets,
  intercepted,
  selectedLogId,
  onSelectLog,
  selectedInterceptId,
  onSelectIntercept,
  onClearLogs,
  onForwardIntercept,
  onDropIntercept,
}: InspectorDrawerProps) {
  const selectedLog =
    activeTab === "log" ? packets.find((p) => p.id === selectedLogId) ?? null : null;
  const selectedIntercept =
    activeTab === "intercept"
      ? intercepted.find((p) => p.id === selectedInterceptId) ?? intercepted[0] ?? null
      : null;

  return (
    <section className={`inspector-dock ${collapsed ? "collapsed" : ""}`}>
      <div className="dock-header">
        <div className="dock-tabs">
          <button
            className={`dock-tab ${activeTab === "log" ? "active" : ""}`}
            onClick={() => {
              onTabChange("log");
              if (collapsed) onToggleCollapse();
            }}
          >
            <Terminal size={13} />
            <span>Live Packet Log</span>
            <span className="badge">{packets.length}</span>
          </button>

          <button
            className={`dock-tab ${activeTab === "intercept" ? "active" : ""}`}
            onClick={() => {
              onTabChange("intercept");
              if (collapsed) onToggleCollapse();
            }}
          >
            <PauseCircle size={13} color={intercepted.length > 0 ? "var(--sig-tamper)" : undefined} />
            <span>Intercept Queue</span>
            <span className={`badge ${intercepted.length > 0 ? "badge-warn" : ""}`}>
              {intercepted.length}
            </span>
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {activeTab === "log" && !collapsed && (
            <button className="btn" style={{ height: 24, fontSize: 11.5 }} onClick={onClearLogs}>
              <Trash2 size={12} /> Clear
            </button>
          )}
          <button className="node-icon-btn" onClick={onToggleCollapse} title={collapsed ? "Expand dock" : "Collapse dock"}>
            {collapsed ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>
        </div>
      </div>

      {!collapsed && (
        <div className="dock-split">
          <div className="packet-table-wrap">
            {activeTab === "log" ? (
              <table className="packet-table mono">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Dir</th>
                    <th>Proto</th>
                    <th>Endpoint</th>
                    <th>Len</th>
                    <th>Action</th>
                    <th>Delay</th>
                  </tr>
                </thead>
                <tbody>
                  {packets.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ textAlign: "center", padding: 24, color: "var(--ink-muted)" }}>
                        Start the engine to watch packets flow through your node graph.
                      </td>
                    </tr>
                  ) : (
                    packets.map((pkt) => (
                      <tr
                        key={pkt.id}
                        className={pkt.id === selectedLogId ? "selected" : ""}
                        onClick={() => onSelectLog(pkt.id)}
                      >
                        <td style={{ color: "var(--ink-muted)" }}>{formatTime(pkt.timestamp_ms)}</td>
                        <td style={{ color: pkt.direction === "outbound" ? "var(--sig-wire)" : "var(--sig-ok)" }}>
                          {pkt.direction === "outbound" ? "OUT" : "IN"}
                        </td>
                        <td>{pkt.protocol.toUpperCase()}</td>
                        <td style={{ maxWidth: 250, overflow: "hidden", textOverflow: "ellipsis" }}>
                          {pkt.direction === "outbound" ? pkt.dst : pkt.src}
                        </td>
                        <td>{pkt.total_len} B</td>
                        <td>
                          <span className={tagClass(pkt.action)}>{pkt.action}</span>
                        </td>
                        <td style={{ color: pkt.delay_ms > 0 ? "var(--sig-delay)" : "var(--ink-muted)" }}>
                          {pkt.delay_ms > 0 ? `+${pkt.delay_ms}ms` : "—"}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            ) : (
              <table className="packet-table mono">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Time</th>
                    <th>Proto</th>
                    <th>Destination</th>
                    <th>Payload</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {intercepted.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: "center", padding: 24, color: "var(--ink-muted)" }}>
                        No packets currently paused. Wire a Pause / Intercept node to edit frames manually.
                      </td>
                    </tr>
                  ) : (
                    intercepted.map((pkt) => (
                      <tr
                        key={pkt.id}
                        className={pkt.id === selectedIntercept?.id ? "selected" : ""}
                        onClick={() => onSelectIntercept(pkt.id)}
                      >
                        <td>#{pkt.id}</td>
                        <td style={{ color: "var(--ink-muted)" }}>{formatTime(pkt.timestamp_ms)}</td>
                        <td>{pkt.protocol.toUpperCase()}</td>
                        <td>{pkt.dst}</td>
                        <td>{pkt.payload_len} B</td>
                        <td>
                          <span className="action-tag tag-tamper">PAUSED</span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            )}
          </div>

          <HexInspector
            logPacket={selectedLog}
            interceptPacket={selectedIntercept}
            onForwardIntercept={onForwardIntercept}
            onDropIntercept={onDropIntercept}
          />
        </div>
      )}
    </section>
  );
}
