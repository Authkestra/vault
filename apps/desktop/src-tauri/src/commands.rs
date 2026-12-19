//! Tauri IPC commands exposed to the desktop frontend.
//!
//! Findings are streamed through a typed [`tauri::ipc::Channel`] instead of
//! global events: the contract is defined once in Rust and the frontend
//! receives every finding as soon as the scanner produces it.
//!
//! Only masked previews and SHA-256 fingerprints ever cross this boundary; raw
//! secret values never leave the core crate.

use std::path::PathBuf;

use authkestra_vault_core::scanner::scan_directories;
use authkestra_vault_core::{Finding, FindingStore, FixAction, FixPreview, ScanConfig};
use serde::Serialize;

/// Events streamed to the frontend during a scan.
#[derive(Clone, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ScanEvent {
    Finding(Finding),
    Finished { total: usize },
}

/// Return the default scan roots that exist on disk.
///
/// Candidate directories are `~/dev`, `~/projects`, `~/workspace`, `~/.claude`,
/// `~/.aws` and `~/.ssh`; missing ones are omitted so the UI never offers a
/// folder the scanner would reject.
#[tauri::command]
pub fn get_default_scan_roots() -> Vec<String> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };

    ["dev", "projects", "workspace", ".claude", ".aws", ".ssh"]
        .into_iter()
        .map(|directory| home.join(directory))
        .filter(|path| path.is_dir())
        .map(path_to_string)
        .collect()
}

/// Scan the configured roots and stream findings to `on_event`.
///
/// The blocking directory walk runs on Tauri's blocking thread pool so the IPC
/// runtime stays responsive. Snooze state is read from the local SQLite store
/// and attached to each finding before it is sent.
#[tauri::command]
pub async fn start_scan(
    config: ScanConfig,
    on_event: tauri::ipc::Channel<ScanEvent>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = FindingStore::open_default().map_err(|error| error.to_string())?;

        let total = scan_directories(&config, |mut finding| {
            finding.snoozed = store.is_snoozed(&finding.id).unwrap_or(false);
            // A closed channel only means the frontend stopped listening; keep
            // scanning so the store stays consistent.
            let _ = on_event.send(ScanEvent::Finding(finding));
        })
        .map_err(|error| error.to_string())?;

        on_event
            .send(ScanEvent::Finished { total })
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

/// Persist the snooze state of a finding.
#[tauri::command]
pub fn snooze_finding(id: String, fingerprint: String, snoozed: bool) -> Result<(), String> {
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    store
        .set_snoozed(&id, &fingerprint, snoozed)
        .map_err(|error| error.to_string())
}

/// Preview the file change a fix would make without touching disk.
#[tauri::command]
pub fn preview_fix(action: FixAction) -> Result<FixPreview, String> {
    authkestra_vault_core::fixes::preview_fix(&action).map_err(|error| error.to_string())
}

/// Apply a fix, creating a `.bak` backup and writing atomically.
#[tauri::command]
pub fn apply_fix(action: FixAction) -> Result<(), String> {
    authkestra_vault_core::fixes::apply_fix(&action).map_err(|error| error.to_string())
}

fn path_to_string(path: PathBuf) -> String {
    path.to_string_lossy().into_owned()
}
