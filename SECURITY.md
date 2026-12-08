# Security Policy

## Intended Use

ChaosWire is designed for **software engineering, game netcode QA, chaos engineering, and authorized binary protocol security testing** on systems you own or have explicit permission to test.

## Built-In Safety & Hardening

- **Fail-Open Cleanup:** Clicking **Panic Stop**, stopping capture, or exiting the application immediately flushes held/delayed packets and shuts down WinDivert handles so host networking is never left disrupted.
- **DLL Search-Order Protection:** `WinDivert.dll` is loaded dynamically only from strictly absolute candidate paths (verified by unit tests in `crates/chaos-core`).
- **PID-Reuse Protection:** Recursive child-process tracking verifies process creation timestamps so recycled Windows PIDs are never misattributed to a target process tree.
- **Strict WebView CSP:** The Tauri v2 frontend enforces a restrictive Content Security Policy (`default-src 'self'`).
- **Privilege Minimization:** Full Sandbox Simulation mode runs without Administrator privileges or kernel driver loading.

## Reporting a Vulnerability

If you discover a security issue (e.g., privilege escalation, DLL loading flaw, memory safety issue in FFI, or IPC bypass), please **do not** open a public issue. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" in the Security tab) with reproduction steps and affected versions.
