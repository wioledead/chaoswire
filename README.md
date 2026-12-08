# ChaosWire

**Per-process Windows network chaos studio — visual node patch-bay, live packet interceptor, and Hex/ASCII editor for raw TCP/UDP.**

[![CI](https://github.com/wioledead/chaoswire/actions/workflows/ci.yml/badge.svg)](https://github.com/wioledead/chaoswire/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square)](https://github.com/wioledead/chaoswire)
[![Engine](https://img.shields.io/badge/core-Rust%20%2B%20WinDivert%202.2-DEA584?style=flat-square)](https://reqrypt.org/windivert.html)
[![UI](https://img.shields.io/badge/UI-Tauri%20v2%20%2B%20XYFlow-38BDF8?style=flat-square)](https://v2.tauri.app/)
[![License](https://img.shields.io/badge/license-MIT-22C55E?style=flat-square)](LICENSE)

> Think **clumsy + Burp Intercept + a modular node graph**, scoped cleanly to a single Windows `.exe` (and its child processes) without touching the rest of your system's network traffic.

![ChaosWire — Live Node Patch-Bay & Packet Inspector](docs/demo-pipeline.gif)
*Targeting `NetcodeDemo.exe`, hot-reloading a new `Drop / Burst Loss` node onto the `Else` branch while traffic is flowing, and inspecting raw Hex/ASCII frames.*

---

## Why ChaosWire?

| Capability | ChaosWire | clumsy | Burp / Fiddler / mitmproxy | Toxiproxy | Wireshark |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Per-process `.exe` targeting (+ children)** | Yes | Manual IP/port filter | Proxy-aware apps only | Requires proxy config | Passive only |
| **Raw TCP & UDP (non-HTTP / games / custom)** | Yes | Yes | HTTP(S) focused | TCP only | Passive only |
| **Visual branching node graph (`Match`/`Else`)** | Yes | No | No | No | No |
| **Stateful rules (Every N-th, Burst, Reorder)** | Yes | Basic | Plugins | Basic toxics | No |
| **Live pause, Hex edit & checksum recalc** | Yes | No | HTTP bodies | No | No |
| **Live hot-reload without restarting capture** | Yes | No | Partial | API call | N/A |

Built for **game netcode QA**, **desktop/distributed-systems resilience testing**, and **binary protocol research**.

---

## Key Features

- **Process-Scoped Interception (+ Child Tree):** Pick any running Windows process from a searchable list with live TCP/UDP socket counts. Combines WinDivert `SOCKET` layer events (`BIND`/`CONNECT`/`LISTEN`/`ACCEPT`/`CLOSE`) with Windows IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and verifies process creation timestamps to prevent PID-reuse collisions.
- **Branching Visual Pipeline (`ArcSwap` Hot-Reload):** Connect Filters (`Match` / `Else` outputs) to Chaos Actions on an interactive XYFlow canvas. Graphs compile into a flat Rust pipeline and swap atomically while traffic is flowing—zero capture restarts.
- **Manual Intercept Queue & Hex/ASCII Editor:** Pause matching packets in flight, inspect or edit payload bytes in hex, recalculate IPv4/IPv6/TCP/UDP checksums automatically (RFC 1071), and forward or drop individual frames.
- **5 Built-In Chaos Presets:**
  - *UDP Split: Delay 3rd + Tamper Rest* (`UDP > 100B` → every 3rd delayed 400 ms, rest replace `1A 2B` → `FF 00`)
  - *Subway 3G* (280 ms ±120 ms jitter, 8% burst loss, 256 kbps tail-drop throttle)
  - *Flaky Wi-Fi* (out-of-order window, 10% duplicate, jitter spikes)
  - *Kill Connection on Header Match* (matches payload signature → bidirectional IPv4/IPv6 TCP `RST`)
  - *Manual Intercept & Hex Tamper* (pauses matching frames for live inspection)
- **Fail-Open Panic Stop:** Clicking **Panic Stop** or closing the window immediately flushes delayed/held packets and shuts down WinDivert handles so host networking is never left stuck.
- **Sandbox Simulation Mode:** Test pipelines, presets, and manual hex editing safely with synthetic traffic—no Administrator privileges or WinDivert driver required.

### Manual Intercept & Live Hex Editing

![ChaosWire — Manual Intercept Queue & Hex Editor](docs/demo-intercept.gif)
*Pausing matching packets in flight, editing payload bytes in hex (with automatic IPv4/IPv6/TCP/UDP checksum recalculation), forwarding or dropping individual frames, and stopping fail-open via Panic Stop.*

---

## Node Reference

| Category | Nodes |
| :--- | :--- |
| **Source** | `Process Traffic` (Direction: Inbound / Outbound / Both; Protocol: TCP / UDP / ICMP / All) |
| **Filters** *(Match / Else)* | `Port Range` (`src`/`dst` flags), `Packet Length`, `Payload Match` (ASCII or Hex), `Every N-th`, `Probability %` |
| **Chaos Actions** | `Delay + Jitter`, `Drop / Burst Loss`, `Duplicate`, `Out-of-Order` (window + timeout flush), `Throttle` (bounded queue tail-drop), `Tamper Bytes` (find/replace hex + bit-flip), `Inject TCP RST` (bidirectional IPv4/IPv6), `Pause / Intercept` |

---

## Architecture

```mermaid
flowchart LR
  UI["XYFlow UI + Hex Inspector (React / TS)"]
  IPC["Tauri v2 IPC (160ms batched telemetry)"]
  PIPE["ArcSwap CompiledPipeline (lock-free hot-reload)"]
  WD_NET["WinDivert NETWORK Layer"]
  WD_SOCK["WinDivert SOCKET Layer + IP Helper"]
  PID["PidTracker (5-tuple + LISTEN + TTL)"]
  SCHED["Min-Heap Delay Scheduler & Intercept Queue"]

  UI <--> IPC
  IPC --> PIPE
  WD_SOCK --> PID
  WD_NET --> PID
  PID --> PIPE
  PIPE --> SCHED
  SCHED --> WD_NET
  SCHED -.-> IPC
```

- **[crates/chaos-core](crates/chaos-core):** Pure Rust engine with zero UI dependencies—IPv4/IPv6 (including extension headers & fragment safety) parser, RFC 1071 checksums, DAG compiler with cycle/bounds validation, stateful evaluator, Windows PID tracker, dynamic WinDivert 2.2 FFI (`libloading` via strictly absolute DLL paths), and 17 unit/integration tests.
- **[src-tauri](src-tauri):** Thin Tauri v2 desktop shell with strict CSP, non-blocking `spawn_blocking` commands, idle-aware 160 ms telemetry batching, and `RunEvent::Exit` fail-open cleanup.
- **[src](src):** React 19 + TypeScript + XYFlow patch-bay interface and Hex/ASCII packet inspector.

---

## Quick Start

### Prerequisites
- Windows 10/11 (x64)
- [Rust toolchain](https://rustup.rs/) (`x86_64-pc-windows-msvc`) + Visual Studio Build Tools
- [Node.js](https://nodejs.org/) 20+

### 1. Clone & install frontend dependencies
```powershell
git clone https://github.com/wioledead/chaoswire.git
cd chaoswire
npm install
```

### 2. Fetch official WinDivert 2.2.2 binaries
Required for **Live WinDivert** capture and **release builds** (`src-tauri/tauri.conf.json` bundles `windivert/WinDivert.dll` and `windivert/WinDivert64.sys`):
```powershell
.\scripts\fetch-windivert.ps1
```

### 3. Run in development
```powershell
# Sandbox Simulation mode works without elevation.
# For Live WinDivert capture, run this terminal as Administrator.
npm run tauri dev
```

### 4. Build release installer & run tests
```powershell
cargo test -p chaos-core
npm run build
npm run tauri build
```

---

## Known Limitations & Honest Caveats

- **Encrypted Payloads (TLS / QUIC / Game Crypto):** Delay, drop, jitter, duplicate, reorder, throttle, and TCP `RST` work transparently on encrypted traffic. Raw payload byte tampering only makes sense on unencrypted/debug protocols or unencrypted headers—mutating AEAD-encrypted bytes will fail authentication and cause the peer to drop the packet.
- **Manual TCP Payload Edits:** Editing paused TCP payloads is restricted to **same-length in-place replacement** so `SEQ`/`ACK` stream numbers stay synchronized. UDP packets support arbitrary payload resizing.
- **Kernel Anti-Cheat Software:** Competitive online games using kernel anti-cheat (Vanguard, EAC, BattlEye) may block or flag `WinDivert64.sys`. ChaosWire is built for local development, QA test builds, and authorized testing—not live online games.

---

## Security & Intended Use

ChaosWire is intended exclusively for **software development, QA netcode testing, chaos engineering, and authorized security research**. See [SECURITY.md](SECURITY.md) for hardening details and vulnerability reporting.

## License

ChaosWire source code is licensed under the [MIT License](LICENSE).  
Official [WinDivert](https://reqrypt.org/windivert.html) binaries (`WinDivert.dll` / `WinDivert64.sys`) are loaded dynamically at runtime via `libloading` and are distributed under their upstream **LGPLv3 / GPLv3** license.
