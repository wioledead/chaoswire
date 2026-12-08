use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chaos_core::{
    built_in_presets, list_processes, ChaosEngine, ChaosPreset, EngineConfig, EngineStats,
    InterceptDecision, InterceptedPacket, NodeGraph, PacketRecord, ProcessInfo,
};
use serde::Serialize;
use tauri::{Emitter, Manager, RunEvent, State};

struct AppState {
    engine: Arc<ChaosEngine>,
    shutdown: Arc<AtomicBool>,
}

#[derive(Clone, Serialize)]
struct TelemetryBatch {
    stats: EngineStats,
    packets: Vec<PacketRecord>,
    intercepted: Option<Vec<InterceptedPacket>>,
}

#[tauri::command]
async fn cmd_list_processes() -> Result<Vec<ProcessInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_processes)
        .await
        .map_err(|e| format!("Process listing task failed: {e}"))
}

#[tauri::command]
async fn cmd_get_presets() -> Vec<ChaosPreset> {
    built_in_presets()
}

#[tauri::command]
async fn cmd_get_stats(state: State<'_, AppState>) -> Result<EngineStats, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.stats())
        .await
        .map_err(|e| format!("Stats task failed: {e}"))
}

#[tauri::command]
async fn cmd_start_engine(
    state: State<'_, AppState>,
    config: EngineConfig,
) -> Result<EngineStats, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        engine.start(config)?;
        Ok(engine.stats())
    })
    .await
    .map_err(|e| format!("Start engine task failed: {e}"))?
}

#[tauri::command]
async fn cmd_stop_engine(state: State<'_, AppState>) -> Result<EngineStats, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        engine.stop();
        engine.stats()
    })
    .await
    .map_err(|e| format!("Stop engine task failed: {e}"))
}

#[tauri::command]
async fn cmd_update_graph(state: State<'_, AppState>, graph: NodeGraph) -> Result<(), String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.update_graph(&graph))
        .await
        .map_err(|e| format!("Update graph task failed: {e}"))?
}

#[tauri::command]
async fn cmd_resolve_intercept(
    state: State<'_, AppState>,
    packet_id: u64,
    decision: InterceptDecision,
) -> Result<(), String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.resolve_intercept(packet_id, decision))
        .await
        .map_err(|e| format!("Resolve intercept task failed: {e}"))?
}

#[tauri::command]
async fn cmd_get_intercepted(state: State<'_, AppState>) -> Result<Vec<InterceptedPacket>, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.list_intercepted())
        .await
        .map_err(|e| format!("List intercepted task failed: {e}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let engine = Arc::new(ChaosEngine::new());
    let shutdown = Arc::new(AtomicBool::new(false));

    let app = tauri::Builder::default()
        .manage(AppState {
            engine: Arc::clone(&engine),
            shutdown: Arc::clone(&shutdown),
        })
        .invoke_handler(tauri::generate_handler![
            cmd_list_processes,
            cmd_get_presets,
            cmd_get_stats,
            cmd_start_engine,
            cmd_stop_engine,
            cmd_update_graph,
            cmd_resolve_intercept,
            cmd_get_intercepted,
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            let state = app.state::<AppState>();
            let eng = Arc::clone(&state.engine);
            let stop_flag = Arc::clone(&state.shutdown);

            thread::Builder::new()
                .name("chaos-ui-telemetry".into())
                .spawn(move || {
                    let mut last_intercept_rev = u64::MAX;
                    let mut idle_emitted = false;
                    let mut last_idle_sig: Option<(u64, u64, u64, bool, Option<String>)> = None;
                    while !stop_flag.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(160));
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let rev = eng.intercept_revision();
                        let intercepted = if rev != last_intercept_rev {
                            last_intercept_rev = rev;
                            Some(eng.list_intercepted())
                        } else {
                            None
                        };
                        let stats = eng.stats();
                        let packets = eng.drain_packet_logs();

                        if !stats.running {
                            let sig = (
                                stats.packets_seen,
                                stats.packets_passed,
                                stats.packets_dropped,
                                stats.windivert_available,
                                stats.last_error.clone(),
                            );
                            if packets.is_empty()
                                && intercepted.is_none()
                                && idle_emitted
                                && last_idle_sig.as_ref() == Some(&sig)
                            {
                                continue;
                            }
                            idle_emitted = true;
                            last_idle_sig = Some(sig);
                        } else {
                            idle_emitted = false;
                            last_idle_sig = None;
                        }

                        let batch = TelemetryBatch {
                            stats,
                            packets,
                            intercepted,
                        };
                        let _ = handle.emit("chaos://telemetry", batch);
                    }
                })
                .ok();

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building ChaosWire application");

    let exit_engine = Arc::clone(&engine);
    let exit_flag = Arc::clone(&shutdown);
    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            exit_flag.store(true, Ordering::SeqCst);
            exit_engine.stop();
        }
    });
}
