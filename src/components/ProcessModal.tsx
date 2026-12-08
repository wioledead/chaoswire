import { useMemo, useState } from "react";
import { RefreshCw, X } from "lucide-react";
import type { ProcessInfo } from "../types";

interface ProcessModalProps {
  processes: ProcessInfo[];
  selectedPid: number | null;
  onSelect: (proc: ProcessInfo | null) => void;
  onRefresh: () => void;
  onClose: () => void;
}

export function ProcessModal({
  processes,
  selectedPid,
  onSelect,
  onRefresh,
  onClose,
}: ProcessModalProps) {
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return processes;
    return processes.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        p.exe_path.toLowerCase().includes(q)
    );
  }, [processes, query]);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div style={{ fontWeight: 600, fontSize: 14 }}>Select target Windows process</div>
          <div style={{ display: "flex", gap: 6 }}>
            <button className="btn" onClick={onRefresh}>
              <RefreshCw size={13} /> Refresh
            </button>
            <button className="btn" onClick={onClose} style={{ padding: "0 8px" }}>
              <X size={14} />
            </button>
          </div>
        </div>

        <div style={{ padding: "10px 12px", borderBottom: "1px solid var(--border-hair)" }}>
          <input
            autoFocus
            className="modal-search"
            placeholder="Filter by process name, PID, or path (e.g. game.exe, chrome, 4820)..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div className="modal-list">
          <button
            className="proc-row"
            style={{
              background: selectedPid === null ? "rgba(56, 189, 248, 0.12)" : undefined,
              borderColor: selectedPid === null ? "var(--sig-wire)" : undefined,
            }}
            onClick={() => {
              onSelect(null);
              onClose();
            }}
          >
            <div>
              <div style={{ fontWeight: 600 }}>All host traffic (no PID filter)</div>
              <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                Intercepts matching protocol/port rules across all processes
              </div>
            </div>
            <span className="mono" style={{ color: "var(--ink-muted)" }}>ANY</span>
            <span className="mono" style={{ color: "var(--ink-muted)" }}>—</span>
            <span className="mono" style={{ color: "var(--ink-muted)" }}>—</span>
          </button>

          {filtered.map((proc) => {
            const active = proc.pid === selectedPid;
            const netCount = proc.tcp_connections + proc.udp_endpoints;
            return (
              <button
                key={proc.pid}
                className="proc-row"
                style={{
                  background: active ? "rgba(56, 189, 248, 0.12)" : undefined,
                  borderColor: active ? "var(--sig-wire)" : undefined,
                }}
                onClick={() => {
                  onSelect(proc);
                  onClose();
                }}
              >
                <div style={{ overflow: "hidden" }}>
                  <div style={{ fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {proc.name}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--ink-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {proc.exe_path || "System / protected path"}
                  </div>
                </div>
                <span className="mono" style={{ color: "var(--ink-secondary)" }}>PID {proc.pid}</span>
                <span className="mono" style={{ color: netCount > 0 ? "var(--sig-wire)" : "var(--ink-muted)" }}>
                  {proc.tcp_connections}T / {proc.udp_endpoints}U
                </span>
                <span className="mono" style={{ color: "var(--ink-muted)", fontSize: 11 }}>
                  {proc.child_pids.length > 0 ? `+${proc.child_pids.length} child` : ""}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
