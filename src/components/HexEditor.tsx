import { useEffect, useMemo, useState } from "react";
import { Send, Trash2 } from "lucide-react";
import type { InterceptedPacket, PacketRecord } from "../types";

export function formatHexDump(hex: string, bytesPerLine = 16): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  if (!clean) return "(empty payload)";
  const byteCount = Math.floor(clean.length / 2);
  const lines: string[] = [];
  for (let offset = 0; offset < byteCount; offset += bytesPerLine) {
    const addr = offset.toString(16).padStart(4, "0").toUpperCase();
    const hexParts: string[] = [];
    let ascii = "";
    for (let i = 0; i < bytesPerLine; i++) {
      const idx = offset + i;
      if (idx < byteCount) {
        const pair = clean.slice(idx * 2, idx * 2 + 2);
        hexParts.push(pair);
        const code = parseInt(pair, 16);
        ascii += code >= 32 && code <= 126 ? String.fromCharCode(code) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
      if (i === 7) hexParts.push("");
    }
    lines.push(`${addr}  ${hexParts.join(" ")}  |${ascii}|`);
  }
  return lines.join("\n");
}

function spaceHex(hex: string): string {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  const pairs: string[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    pairs.push(clean.slice(i, i + 2));
  }
  return pairs.join(" ");
}

interface HexInspectorProps {
  logPacket: PacketRecord | null;
  interceptPacket: InterceptedPacket | null;
  onForwardIntercept: (id: number, editedPayloadHex: string) => Promise<void>;
  onDropIntercept: (id: number) => Promise<void>;
}

export function HexInspector({
  logPacket,
  interceptPacket,
  onForwardIntercept,
  onDropIntercept,
}: HexInspectorProps) {
  const [draftHex, setDraftHex] = useState("");
  const [editError, setEditError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (interceptPacket) {
      setDraftHex(spaceHex(interceptPacket.payload_hex));
      setEditError(null);
    }
  }, [interceptPacket?.id]);

  const draftByteLen = useMemo(() => {
    const stripped = draftHex.replace(/[\s,:-]+/g, "").replace(/0[xX]/g, "");
    if (stripped.length === 0) return 0;
    if (stripped.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(stripped)) return -1;
    return stripped.length / 2;
  }, [draftHex]);

  if (interceptPacket) {
    const tcpLengthMismatch =
      interceptPacket.protocol === "tcp" &&
      draftByteLen !== -1 &&
      draftByteLen !== interceptPacket.payload_len;

    const handleForward = async () => {
      if (draftByteLen === -1) {
        setEditError("Hex payload must contain an even number of hex digits.");
        return;
      }
      setBusy(true);
      setEditError(null);
      try {
        await onForwardIntercept(interceptPacket.id, draftHex);
      } catch (err) {
        setEditError(String(err));
      } finally {
        setBusy(false);
      }
    };

    const handleDrop = async () => {
      setBusy(true);
      setEditError(null);
      try {
        await onDropIntercept(interceptPacket.id);
      } catch (err) {
        setEditError(String(err));
      } finally {
        setBusy(false);
      }
    };

    return (
      <div className="hex-pane">
        <div className="hex-meta">
          <span className="mono">
            Paused #{interceptPacket.id} · {interceptPacket.protocol.toUpperCase()} ·{" "}
            {interceptPacket.src} -&gt; {interceptPacket.dst}
          </span>
          <span className="mono" style={{ color: tcpLengthMismatch ? "var(--sig-drop)" : "var(--sig-tamper)" }}>
            Payload: {draftByteLen === -1 ? "invalid hex" : `${draftByteLen} B`}
            {interceptPacket.protocol === "tcp" ? ` (keep ${interceptPacket.payload_len} B for TCP)` : ""}
          </span>
        </div>

        <textarea
          className="hex-textarea"
          spellCheck={false}
          value={draftHex}
          onChange={(e) => setDraftHex(e.target.value)}
        />

        {editError && (
          <div style={{ color: "#fca5a5", fontSize: 11.5 }}>{editError}</div>
        )}

        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 11, color: "var(--ink-muted)" }}>
            Checksums recalculate automatically on inject.
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn btn-panic" disabled={busy} onClick={handleDrop}>
              <Trash2 size={13} /> Drop
            </button>
            <button
              className="btn btn-engage"
              disabled={busy || draftByteLen === -1 || tcpLengthMismatch}
              onClick={handleForward}
            >
              <Send size={13} /> Inject &amp; Forward
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (logPacket) {
    return (
      <div className="hex-pane">
        <div className="hex-meta">
          <span className="mono">
            Packet #{logPacket.id} · {logPacket.protocol.toUpperCase()} · {logPacket.src} -&gt; {logPacket.dst}
          </span>
          <span className="mono">
            Total {logPacket.total_len} B · Payload {logPacket.payload_len} B (offset {logPacket.payload_offset})
          </span>
        </div>
        <div className="hex-dump">{formatHexDump(logPacket.raw_hex)}</div>
      </div>
    );
  }

  return (
    <div className="hex-pane" style={{ justifyContent: "center", alignItems: "center", color: "var(--ink-muted)" }}>
      Select a packet in the log or pause traffic with an Intercept node to inspect and edit bytes.
    </div>
  );
}
