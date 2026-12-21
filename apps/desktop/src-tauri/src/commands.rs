//! Tauri IPC commands exposed to the desktop frontend.
//!
//! Findings are streamed through a typed [`tauri::ipc::Channel`] instead of
//! global events: the contract is defined once in Rust and the frontend
//! receives every finding as soon as the scanner produces it.
//!
//! Only masked previews and SHA-256 fingerprints ever cross this boundary; raw
//! secret values never leave the core crate.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use authkestra_vault_core::scanner::scan_directories;
use authkestra_vault_core::{
    Finding, FindingStore, FixAction, FixPreview, ScanConfig, VaultSecretMeta,
};
use serde::{Deserialize, Serialize};
use tauri::Manager;

/// Events streamed to the frontend during a scan.
#[derive(Clone, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ScanEvent {
    Finding(Finding),
    Finished { total: usize },
}

/// Findings from the most recent scan, keyed by finding id.
#[derive(Default)]
pub struct AppState {
    pub findings: Mutex<HashMap<String, Finding>>,
}

/// The restricted set of fixes the frontend may request.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixKind {
    AddToGitignore,
    AddClaudeDenyRule,
    MoveToKeyring,
}

/// A fix request addressing a scan finding rather than arbitrary paths.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FixRequest {
    pub finding_id: String,
    pub kind: FixKind,
}

/// Metadata for a migrated keyring entry that could not yet be recorded in SQLite.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingVaultMeta {
    pub service: String,
    pub account: String,
    pub source_file: String,
}

/// Result returned by [`apply_fix`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApplyFixResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_vault_meta: Option<PendingVaultMeta>,
}

/// Result returned by [`check_keyring_status`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyringStatus {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Return the user's home directory independent of editable scan scopes.
#[tauri::command]
pub fn get_home_dir() -> Option<String> {
    dirs::home_dir().map(path_to_string)
}

/// Probe OS keyring availability without storing or modifying any secret.
#[tauri::command]
pub async fn check_keyring_status() -> Result<KeyringStatus, String> {
    tauri::async_runtime::spawn_blocking(check_keyring_status_inner)
        .await
        .map_err(|error| error.to_string())
}

fn check_keyring_status_inner() -> KeyringStatus {
    match authkestra_vault_core::keyring_store::get_secret(
        authkestra_vault_core::DEFAULT_KEYRING_SERVICE,
        "__akv_health_probe__",
    ) {
        Ok(_) => KeyringStatus {
            available: true,
            detail: None,
        },
        Err(error) => KeyringStatus {
            available: false,
            detail: Some(error.to_string()),
        },
    }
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
    app: tauri::AppHandle,
) -> Result<(), String> {
    validate_scan_config(&config)?;
    {
        let state = app.state::<AppState>();
        let mut findings = state
            .findings
            .lock()
            .map_err(|_| "finding state is unavailable".to_owned())?;
        findings.clear();
    }

    tauri::async_runtime::spawn_blocking(move || {
        let store = FindingStore::open_default().map_err(|error| error.to_string())?;
        let state = app.state::<AppState>();

        let total = scan_directories(&config, |mut finding| {
            finding.snoozed = store
                .is_snoozed(&finding.fingerprint, &finding.file_path)
                .unwrap_or(false);
            if let Ok(mut findings) = state.findings.lock() {
                findings.insert(finding.id.clone(), finding.clone());
            }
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

/// Persist the snooze state of a finding from the current scan.
#[tauri::command]
pub fn snooze_finding(
    id: String,
    fingerprint: String,
    snoozed: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let finding = stored_finding(&state, &id)?;
    if finding.fingerprint != fingerprint {
        return Err("finding fingerprint does not match the current scan".to_owned());
    }
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    store
        .set_snoozed(&finding.fingerprint, &finding.file_path, snoozed)
        .map_err(|error| error.to_string())
}

/// Preview the file change a fix would make without touching disk.
#[tauri::command]
pub fn preview_fix(
    request: FixRequest,
    state: tauri::State<'_, AppState>,
) -> Result<FixPreview, String> {
    let finding = stored_finding(&state, &request.finding_id)?;
    let action = build_fix_action(&finding, request.kind)?;
    authkestra_vault_core::fixes::preview_fix(&action).map_err(|error| error.to_string())
}

/// Apply a fix, creating a `.bak` backup and writing atomically.
///
/// When a `MoveToKeyring` fix succeeds, its non-sensitive metadata is recorded
/// in the local SQLite store so the migrated entry appears in the Vault tab.
/// If metadata persistence fails after the fix succeeds, the completed fix is
/// still returned as `Ok` with a warning and retryable metadata payload.
#[tauri::command]
pub fn apply_fix(
    request: FixRequest,
    state: tauri::State<'_, AppState>,
) -> Result<ApplyFixResult, String> {
    let finding = stored_finding(&state, &request.finding_id)?;
    let action = build_fix_action(&finding, request.kind)?;
    apply_fix_with(
        &action,
        |fix_action| {
            authkestra_vault_core::fixes::apply_fix(fix_action).map_err(|error| error.to_string())
        },
        |service, account, file_path| {
            let store = FindingStore::open_default().map_err(|error| error.to_string())?;
            record_migrated_secret_meta(&store, service, account, file_path).map(|_| ())
        },
    )
}

fn apply_fix_with<F, R>(
    action: &FixAction,
    run_fix: F,
    record_meta: R,
) -> Result<ApplyFixResult, String>
where
    F: FnOnce(&FixAction) -> Result<(), String>,
    R: FnOnce(&str, &str, &str) -> Result<(), String>,
{
    run_fix(action)?;
    if let FixAction::MoveToKeyring {
        file_path,
        service,
        account,
        ..
    } = action
    {
        let resolved_service = {
            let trimmed = service.trim();
            if trimmed.is_empty() {
                authkestra_vault_core::DEFAULT_KEYRING_SERVICE
            } else {
                trimmed
            }
        };
        if let Err(error) = record_meta(resolved_service, account, file_path) {
            return Ok(ApplyFixResult {
                warning: Some(format!(
                    "Secret moved to keyring://{resolved_service}/{account}, but Vault metadata could not be saved: {error}"
                )),
                pending_vault_meta: Some(PendingVaultMeta {
                    service: resolved_service.to_owned(),
                    account: account.clone(),
                    source_file: file_path.clone(),
                }),
            });
        }
    }
    Ok(ApplyFixResult::default())
}

/// Retry recording metadata for an already-completed keyring migration.
#[tauri::command]
pub fn record_vault_secret_meta(meta: PendingVaultMeta) -> Result<VaultSecretMeta, String> {
    let service = validate_keyring_identifier("service", &meta.service)?;
    let account = validate_keyring_identifier("account", &meta.account)?;
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    record_migrated_secret_meta(&store, &service, &account, &meta.source_file)
}

/// List non-sensitive metadata for all secrets managed in the Vault.
#[tauri::command]
pub fn list_vault_secrets() -> Result<Vec<VaultSecretMeta>, String> {
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    store.list_secrets_meta().map_err(|error| error.to_string())
}

/// Add or rotate a secret in the OS keyring and persist its metadata only.
#[tauri::command]
pub fn upsert_vault_secret(
    service: String,
    account: String,
    secret: String,
    description: Option<String>,
) -> Result<VaultSecretMeta, String> {
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    upsert_vault_secret_in_store(&store, service, account, secret, description)
}

/// Delete a secret from the OS keyring and remove its metadata row.
#[tauri::command]
pub fn delete_vault_secret(service: String, account: String) -> Result<(), String> {
    let store = FindingStore::open_default().map_err(|error| error.to_string())?;
    delete_vault_secret_in_store(&store, service, account)
}

fn validate_keyring_identifier(field: &str, raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("{field} cannot contain whitespace"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} contains invalid control characters"));
    }
    if value == "." || value.contains("..") || value.contains('/') || value.contains('\\') {
        return Err(format!(
            "{field} cannot contain path traversal or slash characters"
        ));
    }
    Ok(value.to_owned())
}

fn upsert_vault_secret_in_store(
    store: &FindingStore,
    service: String,
    account: String,
    secret: String,
    description: Option<String>,
) -> Result<VaultSecretMeta, String> {
    upsert_vault_secret_with(store, service, account, secret, description, |meta| {
        store
            .upsert_secret_meta_returning(meta)
            .map_err(|error| error.to_string())
    })
}

fn upsert_vault_secret_with<F>(
    store: &FindingStore,
    service: String,
    account: String,
    secret: String,
    description: Option<String>,
    persist_meta: F,
) -> Result<VaultSecretMeta, String>
where
    F: FnOnce(&VaultSecretMeta) -> Result<VaultSecretMeta, String>,
{
    let service = validate_keyring_identifier("service", &service)?;
    let account = validate_keyring_identifier("account", &account)?;
    if secret.trim().is_empty() {
        return Err("secret value cannot be empty".to_owned());
    }

    let existing = store
        .get_secret_meta(&service, &account)
        .map_err(|error| error.to_string())?;
    let source_file = existing.as_ref().and_then(|meta| meta.source_file.clone());
    let resolved_description = match description {
        Some(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => existing.and_then(|meta| meta.description),
    };

    authkestra_vault_core::keyring_store::set_secret(&service, &account, &secret)
        .map_err(|error| error.to_string())?;

    let meta = VaultSecretMeta {
        service: service.clone(),
        account: account.clone(),
        description: resolved_description,
        source_file,
        updated_at: String::new(),
    };
    persist_meta(&meta).map_err(|meta_error| {
        // Do not overwrite/delete the keyring entry here without cross-process
        // coordination, because a competing writer may have stored a newer value.
        format!(
            "secret was saved in the OS keyring (keyring://{service}/{account}), but local Vault metadata could not be saved ({meta_error}); retry saving to record the Vault metadata row"
        )
    })
}

fn delete_vault_secret_in_store(
    store: &FindingStore,
    service: String,
    account: String,
) -> Result<(), String> {
    delete_vault_secret_with(service, account, |svc, acct| {
        store
            .delete_secret_meta(svc, acct)
            .map_err(|error| error.to_string())
    })
}

fn delete_vault_secret_with<F>(
    service: String,
    account: String,
    delete_meta: F,
) -> Result<(), String>
where
    F: FnOnce(&str, &str) -> Result<(), String>,
{
    let service = validate_keyring_identifier("service", &service)?;
    let account = validate_keyring_identifier("account", &account)?;

    authkestra_vault_core::keyring_store::delete_secret(&service, &account)
        .map_err(|error| error.to_string())?;
    if let Err(error) = delete_meta(&service, &account) {
        return Err(format!(
            "secret was removed from the OS keyring (keyring://{service}/{account}), but local Vault metadata could not be deleted ({error}); delete the entry again to clear the stale metadata row"
        ));
    }
    Ok(())
}

fn record_migrated_secret_meta(
    store: &FindingStore,
    service: &str,
    account: &str,
    source_file: &str,
) -> Result<VaultSecretMeta, String> {
    let service = {
        let trimmed = service.trim();
        if trimmed.is_empty() {
            authkestra_vault_core::DEFAULT_KEYRING_SERVICE
        } else {
            trimmed
        }
    };
    let description = store
        .get_secret_meta(service, account)
        .map_err(|error| error.to_string())?
        .and_then(|meta| meta.description);
    let meta = VaultSecretMeta {
        service: service.to_owned(),
        account: account.to_owned(),
        description,
        source_file: Some(source_file.to_owned()),
        updated_at: String::new(),
    };
    store
        .upsert_secret_meta_returning(&meta)
        .map_err(|error| error.to_string())
}

fn validate_scan_config(config: &ScanConfig) -> Result<(), String> {
    if config.roots.is_empty() {
        return Err("scan requires at least one root directory".to_owned());
    }
    for root in &config.roots {
        if root.trim().is_empty() {
            return Err("scan root path cannot be empty".to_owned());
        }
        if !Path::new(root).is_dir() {
            return Err(format!(
                "scan root does not exist or is not a directory: {root}"
            ));
        }
    }
    Ok(())
}

fn stored_finding(state: &AppState, id: &str) -> Result<Finding, String> {
    let findings = state
        .findings
        .lock()
        .map_err(|_| "finding state is unavailable".to_owned())?;
    findings
        .get(id)
        .cloned()
        .ok_or_else(|| format!("unknown finding for the current scan: {id}"))
}

fn build_fix_action(finding: &Finding, kind: FixKind) -> Result<FixAction, String> {
    match kind {
        FixKind::AddToGitignore => {
            let file_path = Path::new(&finding.file_path);
            let repo_root =
                authkestra_vault_core::git::find_git_root(file_path).ok_or_else(|| {
                    format!("file is not inside a Git repository: {}", finding.file_path)
                })?;
            let pattern = gitignore_pattern(file_path)?;
            Ok(FixAction::AddToGitignore {
                repo_root: repo_root.to_string_lossy().into_owned(),
                pattern,
            })
        }
        FixKind::AddClaudeDenyRule => {
            let settings_path = claude_settings_path()?;
            let rule = claude_deny_rule(Path::new(&finding.file_path))?;
            Ok(FixAction::AddClaudeDenyRule {
                settings_path: settings_path.to_string_lossy().into_owned(),
                rule,
            })
        }
        FixKind::MoveToKeyring => {
            if finding.category == authkestra_vault_core::FindingCategory::PrivateKeyFile
                || finding.rule_id == "private-key-header"
            {
                return Err(
                    "moving private key files to the OS keyring is not supported; use .gitignore or Claude deny rules instead"
                        .to_owned(),
                );
            }
            let finding_suffix: String = finding.id.chars().take(8).collect();
            let account = match &finding.key_name {
                Some(key_name) => {
                    let sanitized = sanitize_migrated_key_name(key_name);
                    if sanitized.is_empty() {
                        finding.id.chars().take(16).collect()
                    } else {
                        format!("{sanitized}-{finding_suffix}")
                    }
                }
                None => finding.id.chars().take(16).collect(),
            };
            Ok(FixAction::MoveToKeyring {
                finding_id: finding.id.clone(),
                file_path: finding.file_path.clone(),
                line_number: finding.line_number,
                fingerprint: finding.fingerprint.clone(),
                service: authkestra_vault_core::DEFAULT_KEYRING_SERVICE.to_owned(),
                account,
            })
        }
    }
}

fn sanitize_migrated_key_name(raw: &str) -> String {
    let mut sanitized: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '\\') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", ".");
    }
    sanitized.trim_matches(['.', '_']).to_owned()
}

fn gitignore_pattern(file_path: &Path) -> Result<String, String> {
    let name = file_name(file_path)?;
    if name.starts_with(".env") {
        Ok(".env*".to_owned())
    } else {
        Ok(name.to_owned())
    }
}

fn claude_settings_path() -> Result<PathBuf, String> {
    dirs::home_dir()
        .map(|home| home.join(".claude").join("settings.json"))
        .ok_or_else(|| "cannot determine home directory for ~/.claude/settings.json".to_owned())
}

fn claude_deny_rule(file_path: &Path) -> Result<String, String> {
    let name = file_name(file_path)?;
    let lower_name = name.to_lowercase();
    let in_hidden_dir = |directory: &str| {
        file_path
            .ancestors()
            .skip(1)
            .filter_map(Path::file_name)
            .any(|ancestor| ancestor.to_string_lossy().eq_ignore_ascii_case(directory))
    };

    if in_hidden_dir(".ssh") {
        Ok("Read(~/.ssh/*)".to_owned())
    } else if in_hidden_dir(".aws") {
        Ok("Read(~/.aws/*)".to_owned())
    } else if lower_name.starts_with(".env") {
        Ok("Read(.env*)".to_owned())
    } else if lower_name.ends_with(".pem") {
        Ok("Read(**/*.pem)".to_owned())
    } else if lower_name.ends_with(".key") {
        Ok("Read(**/*.key)".to_owned())
    } else {
        Ok(format!("Read({name})"))
    }
}

fn file_name(file_path: &Path) -> Result<&str, String> {
    file_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            format!(
                "finding path has no valid file name: {}",
                file_path.display()
            )
        })
}

fn path_to_string(path: PathBuf) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use authkestra_vault_core::FindingCategory;

    fn finding(file_path: &str) -> Finding {
        Finding {
            id: "finding-1".to_owned(),
            fingerprint: "fingerprint-1".to_owned(),
            file_path: file_path.to_owned(),
            line_number: Some(1),
            key_name: Some("API_KEY".to_owned()),
            masked_preview: "sk-p...0000".to_owned(),
            rule_id: "generic-env-secret".to_owned(),
            severity: authkestra_vault_core::Severity::High,
            category: FindingCategory::HardcodedSecret,
            is_git_ignored: false,
            is_git_tracked: false,
            snoozed: false,
        }
    }

    #[test]
    fn rejects_empty_or_missing_scan_roots() {
        let empty = ScanConfig {
            roots: Vec::new(),
            max_file_size_bytes: 1024,
        };
        assert!(validate_scan_config(&empty).is_err());

        let blank = ScanConfig {
            roots: vec!["   ".to_owned()],
            max_file_size_bytes: 1024,
        };
        assert!(validate_scan_config(&blank).is_err());

        let missing = ScanConfig {
            roots: vec!["/definitely/not/a/real/scan/root".to_owned()],
            max_file_size_bytes: 1024,
        };
        assert!(validate_scan_config(&missing).is_err());
    }

    #[test]
    fn resolves_gitignore_fix_from_stored_finding() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        let nested = root.join("config");
        std::fs::create_dir(&nested).unwrap();
        let env_file = nested.join(".env.local");
        std::fs::write(&env_file, "API_KEY=secret\n").unwrap();

        let stored = finding(&env_file.to_string_lossy());
        let action = build_fix_action(&stored, FixKind::AddToGitignore).unwrap();
        match action {
            FixAction::AddToGitignore { repo_root, pattern } => {
                assert_eq!(Path::new(&repo_root), root);
                assert_eq!(pattern, ".env*");
            }
            _ => panic!("expected a gitignore action"),
        }
    }

    #[test]
    fn resolves_claude_deny_rule_from_stored_finding() {
        let rule = claude_deny_rule(Path::new("/home/user/.ssh/id_ed25519")).unwrap();
        assert_eq!(rule, "Read(~/.ssh/*)");
        assert_eq!(
            claude_deny_rule(Path::new("/repo/certs/server.KEY")).unwrap(),
            "Read(**/*.key)"
        );
        assert_eq!(
            claude_deny_rule(Path::new("/repo/.env.local")).unwrap(),
            "Read(.env*)"
        );
        let action =
            build_fix_action(&finding("/repo/secrets.json"), FixKind::AddClaudeDenyRule).unwrap();
        match action {
            FixAction::AddClaudeDenyRule { rule, .. } => {
                assert_eq!(rule, "Read(secrets.json)");
            }
            _ => panic!("expected a Claude deny action"),
        }
    }

    #[test]
    fn resolves_move_to_keyring_with_akv_default_service_and_scoped_account() {
        let mut finding_a = finding("/repo-a/.env");
        finding_a.id = "aaaa111122223333".to_owned();
        let mut finding_b = finding("/repo-b/.env");
        finding_b.id = "bbbb444455556666".to_owned();

        let action_a = build_fix_action(&finding_a, FixKind::MoveToKeyring).unwrap();
        let action_b = build_fix_action(&finding_b, FixKind::MoveToKeyring).unwrap();

        match (action_a, action_b) {
            (
                FixAction::MoveToKeyring {
                    service: service_a,
                    account: account_a,
                    ..
                },
                FixAction::MoveToKeyring {
                    service: service_b,
                    account: account_b,
                    ..
                },
            ) => {
                assert_eq!(service_a, "akv");
                assert_eq!(service_b, "akv");
                assert_eq!(account_a, "API_KEY-aaaa1111");
                assert_eq!(account_b, "API_KEY-bbbb4444");
                assert_ne!(account_a, account_b);
            }
            _ => panic!("expected move_to_keyring actions"),
        }
    }

    #[test]
    fn rejects_move_to_keyring_for_private_key_findings() {
        let mut private_key = finding("/home/user/.ssh/id_ed25519");
        private_key.category = FindingCategory::PrivateKeyFile;
        private_key.rule_id = "private-key-header".to_owned();

        let error = build_fix_action(&private_key, FixKind::MoveToKeyring).unwrap_err();
        assert!(error.contains("private key"));
    }

    #[test]
    fn rejects_invalid_keyring_identifiers_and_empty_secret() {
        let store = FindingStore::in_memory().unwrap();
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../foo",
            "a/b",
            "a\\b",
            "has space",
            "bad\nid",
        ] {
            assert!(
                validate_keyring_identifier("service", bad).is_err(),
                "expected service {bad:?} to be rejected"
            );
            assert!(
                validate_keyring_identifier("account", bad).is_err(),
                "expected account {bad:?} to be rejected"
            );
        }

        let err = upsert_vault_secret_in_store(
            &store,
            "akv".to_owned(),
            "OPENAI_API_KEY".to_owned(),
            "   ".to_owned(),
            None,
        )
        .unwrap_err();
        assert!(err.contains("secret"));
    }

    #[test]
    fn upsert_rotate_and_delete_vault_secret_roundtrip() {
        authkestra_vault_core::keyring_store::test_support::use_mock_keyring();
        let store = FindingStore::in_memory().unwrap();
        let service = "akv-commands-test".to_owned();
        let account = "API_TOKEN_ROUNDTRIP".to_owned();

        let created = upsert_vault_secret_in_store(
            &store,
            service.clone(),
            account.clone(),
            "initial-secret-value".to_owned(),
            Some("  API token  ".to_owned()),
        )
        .unwrap();
        assert_eq!(created.service, service);
        assert_eq!(created.account, account);
        assert_eq!(created.description.as_deref(), Some("API token"));
        assert!(created.source_file.is_none());
        assert!(!created.updated_at.is_empty());
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &account).unwrap(),
            Some("initial-secret-value".to_owned())
        );

        record_migrated_secret_meta(&store, &service, &account, "/repo/.env").unwrap();
        let after_migrate = store
            .get_secret_meta(&service, &account)
            .unwrap()
            .expect("metadata should exist");
        assert_eq!(after_migrate.description.as_deref(), Some("API token"));
        assert_eq!(after_migrate.source_file.as_deref(), Some("/repo/.env"));

        let rotated = upsert_vault_secret_in_store(
            &store,
            service.clone(),
            account.clone(),
            "rotated-secret-value".to_owned(),
            None,
        )
        .unwrap();
        assert_eq!(rotated.description.as_deref(), Some("API token"));
        assert_eq!(rotated.source_file.as_deref(), Some("/repo/.env"));
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &account).unwrap(),
            Some("rotated-secret-value".to_owned())
        );

        delete_vault_secret_in_store(&store, service.clone(), account.clone()).unwrap();
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &account).unwrap(),
            None
        );
        assert!(store.get_secret_meta(&service, &account).unwrap().is_none());
    }

    #[test]
    fn apply_fix_preserves_success_and_returns_retryable_metadata_when_store_fails() {
        let store = FindingStore::in_memory().unwrap();
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-meta-fail".to_owned(),
            file_path: "/repo/.env".to_owned(),
            line_number: Some(2),
            fingerprint: "fp-123".to_owned(),
            service: String::new(),
            account: "OPENAI_API_KEY-12345678".to_owned(),
        };

        let result = apply_fix_with(
            &action,
            |_| Ok(()),
            |_, _, _| Err("database locked".to_owned()),
        )
        .expect("completed migration must not fail when metadata save fails");

        let warning = result.warning.expect("warning should be returned");
        assert!(warning.contains("keyring://akv/OPENAI_API_KEY-12345678"));
        assert!(warning.contains("database locked"));

        let pending = result
            .pending_vault_meta
            .expect("pending metadata should be returned for retry");
        assert_eq!(pending.service, "akv");
        assert_eq!(pending.account, "OPENAI_API_KEY-12345678");
        assert_eq!(pending.source_file, "/repo/.env");

        // Retry metadata persistence without rerunning the file migration.
        record_migrated_secret_meta(
            &store,
            &pending.service,
            &pending.account,
            &pending.source_file,
        )
        .unwrap();
        let saved = store
            .get_secret_meta("akv", "OPENAI_API_KEY-12345678")
            .unwrap()
            .expect("retried metadata should exist");
        assert_eq!(saved.source_file.as_deref(), Some("/repo/.env"));
    }

    #[test]
    fn normalizes_migrated_account_names_with_double_dots_for_vault_validation() {
        let mut double_dot = finding("/repo/.mcp.json");
        double_dot.id = "1122334455667788".to_owned();
        double_dot.key_name = Some("API..KEY".to_owned());

        let action = build_fix_action(&double_dot, FixKind::MoveToKeyring).unwrap();
        match action {
            FixAction::MoveToKeyring { account, .. } => {
                assert_eq!(account, "API.KEY-11223344");
                assert!(validate_keyring_identifier("account", &account).is_ok());
            }
            _ => panic!("expected move_to_keyring action"),
        }

        let mut dots_only = finding("/repo/.mcp.json");
        dots_only.id = "aabbccddeeff0011".to_owned();
        dots_only.key_name = Some("..".to_owned());

        let fallback_action = build_fix_action(&dots_only, FixKind::MoveToKeyring).unwrap();
        match fallback_action {
            FixAction::MoveToKeyring { account, .. } => {
                assert_eq!(account, "aabbccddeeff0011");
                assert!(validate_keyring_identifier("account", &account).is_ok());
            }
            _ => panic!("expected move_to_keyring action"),
        }
    }

    #[test]
    fn upsert_vault_secret_preserves_keyring_and_reports_partial_failure_on_metadata_error() {
        authkestra_vault_core::keyring_store::test_support::use_mock_keyring();
        let store = FindingStore::in_memory().unwrap();
        let service = "akv-partial-upsert-test".to_owned();
        let new_account = "NEW_ENTRY_PARTIAL".to_owned();

        let add_error = upsert_vault_secret_with(
            &store,
            service.clone(),
            new_account.clone(),
            "new-secret".to_owned(),
            None,
            |_| Err("simulated db error".to_owned()),
        )
        .unwrap_err();
        assert!(add_error.contains("saved in the OS keyring"));
        assert!(add_error.contains("simulated db error"));
        // New secret stays in keyring instead of being blindly deleted.
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &new_account).unwrap(),
            Some("new-secret".to_owned())
        );

        let existing_account = "CONCURRENT_ENTRY".to_owned();
        upsert_vault_secret_in_store(
            &store,
            service.clone(),
            existing_account.clone(),
            "original-secret".to_owned(),
            Some("Keep me".to_owned()),
        )
        .unwrap();

        let rotate_error = upsert_vault_secret_with(
            &store,
            service.clone(),
            existing_account.clone(),
            "our-rotation".to_owned(),
            None,
            |_| {
                // Simulate a competing writer updating the keyring before metadata fails.
                authkestra_vault_core::keyring_store::set_secret(
                    &service,
                    &existing_account,
                    "concurrent-newer-secret",
                )
                .unwrap();
                Err("disk full".to_owned())
            },
        )
        .unwrap_err();
        assert!(rotate_error.contains("saved in the OS keyring"));
        assert!(rotate_error.contains("disk full"));
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &existing_account).unwrap(),
            Some("concurrent-newer-secret".to_owned())
        );

        // Returns persisted row directly without requiring a separate readback.
        let returned = upsert_vault_secret_with(
            &store,
            service.clone(),
            "DIRECT_RETURN_KEY".to_owned(),
            "direct-secret".to_owned(),
            Some("direct".to_owned()),
            |meta| {
                Ok(VaultSecretMeta {
                    updated_at: "2099-04-01T00:00:00Z".to_owned(),
                    ..meta.clone()
                })
            },
        )
        .unwrap();
        assert_eq!(returned.account, "DIRECT_RETURN_KEY");
        assert_eq!(returned.description.as_deref(), Some("direct"));
        assert_eq!(returned.updated_at, "2099-04-01T00:00:00Z");
        assert!(
            store
                .get_secret_meta(&service, "DIRECT_RETURN_KEY")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn delete_vault_secret_reports_partial_outcome_when_metadata_delete_fails() {
        authkestra_vault_core::keyring_store::test_support::use_mock_keyring();
        let store = FindingStore::in_memory().unwrap();
        let service = "akv-partial-delete-test".to_owned();
        let account = "PARTIAL_DELETE_KEY".to_owned();

        upsert_vault_secret_in_store(
            &store,
            service.clone(),
            account.clone(),
            "secret-to-delete".to_owned(),
            None,
        )
        .unwrap();

        let error = delete_vault_secret_with(service.clone(), account.clone(), |_, _| {
            Err("sqlite readonly".to_owned())
        })
        .unwrap_err();
        assert!(error.contains("removed from the OS keyring"));
        assert!(error.contains("delete the entry again"));
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(&service, &account).unwrap(),
            None
        );

        // Retrying delete clears the stale metadata row even though keyring entry is gone.
        delete_vault_secret_in_store(&store, service.clone(), account.clone()).unwrap();
        assert!(store.get_secret_meta(&service, &account).unwrap().is_none());
    }

    #[test]
    fn check_keyring_status_reports_available_without_mutating_keyring() {
        authkestra_vault_core::keyring_store::test_support::use_mock_keyring();
        let status = check_keyring_status_inner();
        assert!(status.available);
        assert!(status.detail.is_none());
        assert_eq!(
            authkestra_vault_core::keyring_store::get_secret(
                authkestra_vault_core::DEFAULT_KEYRING_SERVICE,
                "__akv_health_probe__",
            )
            .unwrap(),
            None
        );
    }
}
