//! akv desktop library: Tauri builder and IPC registration.

mod commands;

use commands::{
    AppState, apply_fix, check_keyring_status, delete_vault_secret, get_default_scan_roots,
    get_home_dir, list_vault_secrets, preview_fix, record_vault_secret_meta, snooze_finding,
    start_scan, upsert_vault_secret,
};

/// Start the Tauri application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_home_dir,
            check_keyring_status,
            get_default_scan_roots,
            start_scan,
            snooze_finding,
            preview_fix,
            apply_fix,
            record_vault_secret_meta,
            list_vault_secrets,
            upsert_vault_secret,
            delete_vault_secret
        ])
        .run(tauri::generate_context!())
        .expect("error while running akv");
}
