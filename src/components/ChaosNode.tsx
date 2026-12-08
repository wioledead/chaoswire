import { memo } from "react";
import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Power, Trash2 } from "lucide-react";
import type { Direction, NodeKind, Protocol } from "../types";

export interface ChaosNodeData {
  label: string;
  enabled: boolean;
  kind: NodeKind;
  onUpdateKind: (id: string, kind: NodeKind) => void;
  onToggleEnabled: (id: string) => void;
  onDelete: (id: string) => void;
  [key: string]: unknown;
}

function accentFor(kind: NodeKind): string {
  switch (kind.type) {
    case "source":
      return "var(--sig-wire)";
    case "filter_port":
    case "filter_length":
    case "filter_payload":
    case "filter_nth":
    case "filter_chance":
      return "var(--sig-filter)";
    case "action_delay":
    case "action_throttle":
    case "action_reorder":
    case "action_duplicate":
      return "var(--sig-delay)";
    case "action_drop":
    case "action_reset":
      return "var(--sig-drop)";
    case "action_tamper":
    case "action_intercept":
      return "var(--sig-tamper)";
  }
}

function isFilterNode(kind: NodeKind): boolean {
  return kind.type.startsWith("filter_");
}

function isTerminalAction(kind: NodeKind): boolean {
  return (
    kind.type === "action_drop" ||
    kind.type === "action_reset" ||
    kind.type === "action_intercept"
  );
}

export const ChaosNode = memo(function ChaosNode({ id, data }: NodeProps) {
  const d = data as unknown as ChaosNodeData;
  const { kind, enabled, label, onUpdateKind, onToggleEnabled, onDelete } = d;
  const accent = accentFor(kind);
  const filter = isFilterNode(kind);
  const isSource = kind.type === "source";
  const terminal = isTerminalAction(kind);

  const setInt = (val: string, fallback: number, min: number, max: number) => {
    const parsed = Number(val);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, Math.trunc(parsed)));
  };

  const setFloat = (val: string, fallback: number, min: number, max: number) => {
    const parsed = Number(val);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
  };

  return (
    <div className={`chaos-node ${enabled ? "" : "disabled"}`}>
      {!isSource && (
        <Handle
          type="target"
          position={Position.Left}
          style={{ width: 9, height: 9, background: accent, border: "2px solid var(--bg-bench)" }}
        />
      )}

      <div className="chaos-node-header">
        <div className="chaos-node-title">
          <span className="dot" style={{ background: accent }} />
          <span>{label}</span>
        </div>
        <div style={{ display: "flex", gap: 2 }}>
          <button
            className="node-icon-btn nodrag"
            title={enabled ? "Disable node" : "Enable node"}
            onClick={() => onToggleEnabled(id)}
          >
            <Power size={13} color={enabled ? accent : undefined} />
          </button>
          {!isSource && (
            <button
              className="node-icon-btn nodrag"
              title="Remove node"
              onClick={() => onDelete(id)}
            >
              <Trash2 size={13} />
            </button>
          )}
        </div>
      </div>

      <div className="chaos-node-body nodrag">
        {kind.type === "source" && (
          <>
            <div className="field-row">
              <label>Direction</label>
              <select
                className="field-select"
                value={kind.direction}
                onChange={(e) => onUpdateKind(id, { ...kind, direction: e.target.value as Direction })}
              >
                <option value="both">Both</option>
                <option value="outbound">Outbound</option>
                <option value="inbound">Inbound</option>
              </select>
            </div>
            <div className="field-row">
              <label>Protocol</label>
              <select
                className="field-select"
                value={kind.protocol}
                onChange={(e) => onUpdateKind(id, { ...kind, protocol: e.target.value as Protocol })}
              >
                <option value="any">Any (TCP/UDP/ICMP)</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
              </select>
            </div>
          </>
        )}

        {kind.type === "filter_port" && (
          <>
            <div className="field-row">
              <label>Port min</label>
              <input
                type="number"
                min={0}
                max={65535}
                step={1}
                className="field-input"
                value={kind.port_min}
                onChange={(e) => onUpdateKind(id, { ...kind, port_min: setInt(e.target.value, 0, 0, 65535) })}
              />
            </div>
            <div className="field-row">
              <label>Port max</label>
              <input
                type="number"
                min={0}
                max={65535}
                step={1}
                className="field-input"
                value={kind.port_max}
                onChange={(e) => onUpdateKind(id, { ...kind, port_max: setInt(e.target.value, 65535, 0, 65535) })}
              />
            </div>
            <div className="field-row">
              <label>Match</label>
              <div className="field-checks">
                <label className="field-check">
                  <input
                    type="checkbox"
                    checked={kind.match_src}
                    onChange={(e) => onUpdateKind(id, { ...kind, match_src: e.target.checked })}
                  />
                  <span>Src</span>
                </label>
                <label className="field-check">
                  <input
                    type="checkbox"
                    checked={kind.match_dst}
                    onChange={(e) => onUpdateKind(id, { ...kind, match_dst: e.target.checked })}
                  />
                  <span>Dst</span>
                </label>
              </div>
            </div>
          </>
        )}

        {kind.type === "filter_length" && (
          <>
            <div className="field-row">
              <label>Min bytes</label>
              <input
                type="number"
                min={0}
                max={65535}
                step={1}
                className="field-input"
                value={kind.min_bytes}
                onChange={(e) => onUpdateKind(id, { ...kind, min_bytes: setInt(e.target.value, 0, 0, 65535) })}
              />
            </div>
            <div className="field-row">
              <label>Max bytes</label>
              <input
                type="number"
                min={0}
                max={65535}
                step={1}
                className="field-input"
                value={kind.max_bytes}
                onChange={(e) => onUpdateKind(id, { ...kind, max_bytes: setInt(e.target.value, 65535, 0, 65535) })}
              />
            </div>
          </>
        )}

        {kind.type === "filter_payload" && (
          <>
            <div className="field-row">
              <label>Mode</label>
              <select
                className="field-select"
                value={kind.ascii_mode ? "ascii" : "hex"}
                onChange={(e) => onUpdateKind(id, { ...kind, ascii_mode: e.target.value === "ascii" })}
              >
                <option value="ascii">ASCII text</option>
                <option value="hex">Hex bytes</option>
              </select>
            </div>
            <div className="field-row">
              <label>Match</label>
              <input
                type="text"
                className="field-input"
                value={kind.pattern}
                placeholder={kind.ascii_mode ? "AUTH" : "1A 2B"}
                onChange={(e) => onUpdateKind(id, { ...kind, pattern: e.target.value })}
              />
            </div>
          </>
        )}

        {kind.type === "filter_nth" && (
          <>
            <div className="field-row">
              <label>Every N-th</label>
              <input
                type="number"
                min={1}
                max={1000000}
                step={1}
                className="field-input"
                value={kind.every_n}
                onChange={(e) => onUpdateKind(id, { ...kind, every_n: setInt(e.target.value, 1, 1, 1000000) })}
              />
            </div>
            <div className="field-row">
              <label>Offset</label>
              <input
                type="number"
                min={0}
                max={1000000}
                step={1}
                className="field-input"
                value={kind.offset}
                onChange={(e) => onUpdateKind(id, { ...kind, offset: setInt(e.target.value, 0, 0, 1000000) })}
              />
            </div>
          </>
        )}

        {kind.type === "filter_chance" && (
          <div className="field-row">
            <label>Probability %</label>
            <input
              type="number"
              min={0}
              max={100}
              step="any"
              className="field-input"
              value={kind.percent}
              onChange={(e) => onUpdateKind(id, { ...kind, percent: setFloat(e.target.value, 50, 0, 100) })}
            />
          </div>
        )}

        {kind.type === "action_delay" && (
          <>
            <div className="field-row">
              <label>Delay (ms)</label>
              <input
                type="number"
                min={0}
                max={60000}
                step={1}
                className="field-input"
                value={kind.base_ms}
                onChange={(e) => onUpdateKind(id, { ...kind, base_ms: setInt(e.target.value, 0, 0, 60000) })}
              />
            </div>
            <div className="field-row">
              <label>Jitter +/- ms</label>
              <input
                type="number"
                min={0}
                max={60000}
                step={1}
                className="field-input"
                value={kind.jitter_ms}
                onChange={(e) => onUpdateKind(id, { ...kind, jitter_ms: setInt(e.target.value, 0, 0, 60000) })}
              />
            </div>
          </>
        )}

        {kind.type === "action_drop" && (
          <>
            <div className="field-row">
              <label>Loss %</label>
              <input
                type="number"
                min={0}
                max={100}
                step="any"
                className="field-input"
                value={kind.percent}
                onChange={(e) => onUpdateKind(id, { ...kind, percent: setFloat(e.target.value, 10, 0, 100) })}
              />
            </div>
            <div className="field-row">
              <label>Burst count</label>
              <input
                type="number"
                min={1}
                max={10000}
                step={1}
                className="field-input"
                value={kind.burst_count}
                onChange={(e) => onUpdateKind(id, { ...kind, burst_count: setInt(e.target.value, 1, 1, 10000) })}
              />
            </div>
          </>
        )}

        {kind.type === "action_duplicate" && (
          <>
            <div className="field-row">
              <label>Chance %</label>
              <input
                type="number"
                min={0}
                max={100}
                step="any"
                className="field-input"
                value={kind.percent}
                onChange={(e) => onUpdateKind(id, { ...kind, percent: setFloat(e.target.value, 15, 0, 100) })}
              />
            </div>
            <div className="field-row">
              <label>Extra copies</label>
              <input
                type="number"
                min={1}
                max={5}
                step={1}
                className="field-input"
                value={kind.copies}
                onChange={(e) => onUpdateKind(id, { ...kind, copies: setInt(e.target.value, 1, 1, 5) })}
              />
            </div>
          </>
        )}

        {kind.type === "action_reorder" && (
          <>
            <div className="field-row">
              <label>Window</label>
              <input
                type="number"
                min={2}
                max={16}
                step={1}
                className="field-input"
                value={kind.window_size}
                onChange={(e) => onUpdateKind(id, { ...kind, window_size: setInt(e.target.value, 4, 2, 16) })}
              />
            </div>
            <div className="field-row">
              <label>Max spread ms</label>
              <input
                type="number"
                min={10}
                max={60000}
                step={1}
                className="field-input"
                value={kind.max_delay_ms}
                onChange={(e) => onUpdateKind(id, { ...kind, max_delay_ms: setInt(e.target.value, 150, 10, 60000) })}
              />
            </div>
          </>
        )}

        {kind.type === "action_throttle" && (
          <div className="field-row">
            <label>Cap (kbps)</label>
            <input
              type="number"
              min={8}
              max={10000000}
              step={1}
              className="field-input"
              value={kind.kbps}
              onChange={(e) => onUpdateKind(id, { ...kind, kbps: setInt(e.target.value, 256, 8, 10000000) })}
            />
          </div>
        )}

        {kind.type === "action_tamper" && (
          <>
            <div className="field-row">
              <label>Find hex</label>
              <input
                type="text"
                className="field-input"
                value={kind.find_hex}
                placeholder="1A 2B"
                onChange={(e) => onUpdateKind(id, { ...kind, find_hex: e.target.value })}
              />
            </div>
            <div className="field-row">
              <label>Replace</label>
              <input
                type="text"
                className="field-input"
                value={kind.replace_hex}
                placeholder="FF 00"
                onChange={(e) => onUpdateKind(id, { ...kind, replace_hex: e.target.value })}
              />
            </div>
            <div className="field-row">
              <label>Bit flip %</label>
              <input
                type="number"
                min={0}
                max={100}
                step="any"
                className="field-input"
                value={kind.bit_flip_percent}
                onChange={(e) => onUpdateKind(id, { ...kind, bit_flip_percent: setFloat(e.target.value, 0, 0, 100) })}
              />
            </div>
          </>
        )}

        {kind.type === "action_reset" && (
          <div className="field-row">
            <label>Trigger %</label>
            <input
              type="number"
              min={0}
              max={100}
              step="any"
              className="field-input"
              value={kind.percent}
              onChange={(e) => onUpdateKind(id, { ...kind, percent: setFloat(e.target.value, 100, 0, 100) })}
            />
          </div>
        )}

        {kind.type === "action_intercept" && (
          <div className="field-row">
            <label>Max queue</label>
            <input
              type="number"
              min={1}
              max={256}
              step={1}
              className="field-input"
              value={kind.max_queue}
              onChange={(e) => onUpdateKind(id, { ...kind, max_queue: setInt(e.target.value, 24, 1, 256) })}
            />
          </div>
        )}

        {filter && (
          <div className="handle-labels">
            <span style={{ color: "var(--sig-ok)" }}>Match</span>
            <span style={{ color: "var(--ink-muted)" }}>Else</span>
          </div>
        )}
      </div>

      {filter ? (
        <>
          <Handle
            id="pass"
            type="source"
            position={Position.Right}
            style={{
              top: kind.type === "filter_port" ? "79%" : "72%",
              width: 9,
              height: 9,
              background: "var(--sig-ok)",
              border: "2px solid var(--bg-bench)",
            }}
          />
          <Handle
            id="reject"
            type="source"
            position={Position.Right}
            style={{
              top: kind.type === "filter_port" ? "91%" : "89%",
              width: 9,
              height: 9,
              background: "var(--ink-muted)",
              border: "2px solid var(--bg-bench)",
            }}
          />
        </>
      ) : (
        !terminal && (
          <Handle
            id="out"
            type="source"
            position={Position.Right}
            style={{ width: 9, height: 9, background: accent, border: "2px solid var(--bg-bench)" }}
          />
        )
      )}
    </div>
  );
});
