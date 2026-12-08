# Contributing to ChaosWire

Contributions, bug reports, and new chaos/filter nodes are welcome!

## Development Setup (Windows x64)

1. Install [Rust](https://rustup.rs/) (`x86_64-pc-windows-msvc`) and [Node.js 20+](https://nodejs.org/).
2. Install JS dependencies:
   ```powershell
   npm install
   ```
3. *(Optional for Live capture & release builds)* Fetch official WinDivert 2.2.2 binaries:
   ```powershell
   .\scripts\fetch-windivert.ps1
   ```
4. Launch in development mode:
   ```powershell
   npm run tauri dev
   ```

## Verification Before Opening a PR

Run all three checks locally:
```powershell
cargo test -p chaos-core
npm run build
cargo check --workspace
```

## Adding a New Filter or Action Node

Nodes follow a strict four-file contract:
1. **`crates/chaos-core/src/model.rs`** — Add the `NodeKind` serde variant.
2. **`crates/chaos-core/src/compiler.rs`** — Add the `CompiledKind` variant and compile-time bounds/hex validation.
3. **`crates/chaos-core/src/evaluator.rs`** — Implement hot-path evaluation (avoid unnecessary allocations and keep step limits bounded).
4. **`src/types.ts` + `src/components/ChaosNode.tsx` + `src/App.tsx`** — Mirror the TypeScript type, add inline node controls, sanitize inputs, and add a palette entry.

Please include deterministic unit tests in `crates/chaos-core/src/lib.rs` for any new node or packet parser behavior.
