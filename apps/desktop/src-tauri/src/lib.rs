//! Authkestra Vault desktop library: Tauri builder and IPC registration.

mod commands;

use commands::{
    AppState, apply_fix, get_default_scan_roots, preview_fix, snooze_finding, start_scan,
};

/// Start the Tauri application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_default_scan_roots,
            start_scan,
            snooze_finding,
            preview_fix,
            apply_fix
        ])
        .run(tauri::generate_context!())
        .expect("error while running Authkestra Vault");
}
