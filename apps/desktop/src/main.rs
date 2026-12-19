use authkestra_vault_core::{
    FindingStore, LegacyFinding, ScanOptions, apply_gitignore_fix, harden_claude_permissions, scan,
};
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager};

#[tauri::command]
fn home_directory(app: AppHandle) -> Result<String, String> {
    app.path()
        .home_dir()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn start_scan(app: AppHandle, roots: Vec<String>) -> Result<(), String> {
    if roots.is_empty() {
        return Err("Choose at least one scan root.".to_owned());
    }
    let roots = roots.into_iter().map(PathBuf::from).collect::<Vec<_>>();
    tauri::async_runtime::spawn_blocking(move || {
        let database_path = app
            .path()
            .app_data_dir()
            .map_err(|error| error.to_string())?
            .join("findings.sqlite3");
        let parent = database_path
            .parent()
            .ok_or_else(|| "Unable to determine the metadata directory.".to_owned())?;
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let store = FindingStore::open(database_path).map_err(|error| error.to_string())?;
        let mut callback_error = None;
        let scan_result = scan(&ScanOptions::new(roots), |finding: LegacyFinding| {
            let mut finding = finding;
            match store.upsert(&finding) {
                Ok(snoozed) => finding.snoozed = snoozed,
                Err(error) => {
                    if callback_error.is_none() {
                        callback_error = Some(error.to_string());
                    }
                    return;
                }
            }
            if let Err(error) = app.emit("scan-finding", finding) {
                if callback_error.is_none() {
                    callback_error = Some(error.to_string());
                }
            }
        });
        scan_result.map_err(|error| error.to_string())?;
        if let Some(error) = callback_error {
            return Err(error);
        }
        app.emit("scan-complete", ())
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
fn snooze_finding(app: AppHandle, fingerprint: String, snoozed: bool) -> Result<(), String> {
    let database_path = app
        .path()
        .app_data_dir()
        .map_err(|error| error.to_string())?
        .join("findings.sqlite3");
    let store = FindingStore::open(database_path).map_err(|error| error.to_string())?;
    store
        .snooze(&fingerprint, snoozed)
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn fix_gitignore(path: String) -> Result<String, String> {
    let result = apply_gitignore_fix(path).map_err(|error| error.to_string())?;
    Ok(match result.backup_path {
        Some(backup) => format!("Updated .gitignore. Backup: {}", backup.display()),
        None => "No .gitignore changes were needed.".to_owned(),
    })
}

#[tauri::command]
fn harden_claude_settings(path: String) -> Result<String, String> {
    let result = harden_claude_permissions(path).map_err(|error| error.to_string())?;
    Ok(match result.backup_path {
        Some(backup) => format!("Added deny rules. Backup: {}", backup.display()),
        None => "Claude settings already include the deny rules.".to_owned(),
    })
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            home_directory,
            start_scan,
            snooze_finding,
            fix_gitignore,
            harden_claude_settings
        ])
        .run(tauri::generate_context!())
        .expect("error while running Authkestra Vault");
}
