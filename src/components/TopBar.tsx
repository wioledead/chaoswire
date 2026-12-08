import { Activity, Cpu, OctagonX, Play, Radio } from "lucide-react";
import type { CaptureMode, ChaosPreset, EngineStats } from "../types";

interface TopBarProps {
  stats: EngineStats;
  mode: CaptureMode;
  onModeChange: (mode: CaptureMode) => void;
  targetPid: number | null;
  targetName: string | null;
  includeChildren: boolean;
  onToggleChildren: (checked: boolean) => void;
  onOpenProcessModal: () => void;
  presets: ChaosPreset[];
  activePresetId: string;
  onSelectPreset: (presetId: string) => void;
  onStart: () => void;
  onPanicStop: () => void;
  engineBusy: boolean;
}

export function TopBar({
  stats,
  mode,
  onModeChange,
  targetPid,
  targetName,
  includeChildren,
  onToggleChildren,
  onOpenProcessModal,
  presets,
  activePresetId,
  onSelectPreset,
  onStart,
  onPanicStop,
  engineBusy,
}: TopBarProps) {
  const targetLabel =
    targetPid !== null
      ? `${targetName ?? "Process"} (PID ${targetPid})`
      : "All host traffic";

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <div className="brand-mark">
            <Activity size={14} />
          </div>
          <span>ChaosWire</span>
        </div>

        <button className="btn" onClick={onOpenProcessModal} title="Choose target Windows process">
          <Cpu size={13} color="var(--sig-wire)" />
          <span>{targetLabel}</span>
          {stats.running && stats.active_pids.length > 1 && (
            <span className="badge">+{stats.active_pids.length - 1}</span>
          )}
        </button>

        <label className="toggle-pill" title="Also intercept child processes spawned by the target">
          <input
            type="checkbox"
            checked={includeChildren}
            onChange={(e) => onToggleChildren(e.target.checked)}
          />
          <span>+ children</span>
        </label>
      </div>

      <div className="topbar-center">
        <select
          className="select-control"
          value={activePresetId}
          onChange={(e) => onSelectPreset(e.target.value)}
          title="Load chaos preset graph"
        >
          {presets.map((p) => (
            <option key={p.id} value={p.id}>
              Preset: {p.name}
            </option>
          ))}
        </select>
      </div>

      <div className="topbar-right">
        <div className="mode-switch" title="Live WinDivert requires Admin + WinDivert.dll; Simulation tests rules safely">
          <button
            className={mode === "live_win_divert" ? "active" : ""}
            disabled={stats.running || engineBusy}
            onClick={() => onModeChange("live_win_divert")}
          >
            <Radio size={11} style={{ marginRight: 4, verticalAlign: -1 }} />
            Live WinDivert
          </button>
          <button
            className={mode === "simulation" ? "active" : ""}
            disabled={stats.running || engineBusy}
            onClick={() => onModeChange("simulation")}
          >
            Sandbox Sim
          </button>
        </div>

        {stats.running ? (
          <button className="btn btn-panic" disabled={engineBusy} onClick={onPanicStop}>
            <OctagonX size={14} /> Panic Stop
          </button>
        ) : (
          <button className="btn btn-engage" disabled={engineBusy} onClick={onStart}>
            <Play size={13} /> Start Chaos
          </button>
        )}
      </div>
    </header>
  );
}
