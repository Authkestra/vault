use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;

pub use crate::models::{FixAction, FixPreview};

#[derive(Debug, Error)]
pub enum FixError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot update {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid JSON in {path}: {source}")]
    InvalidJson {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("cannot serialize JSON for {path}: {source}")]
    SerializeJson {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("Claude settings must be a JSON object: {0}")]
    InvalidSettings(PathBuf),
    #[error("Claude settings permissions.deny must be an array: {0}")]
    InvalidDenyRules(PathBuf),
    #[error("cannot safely patch Claude settings without changing unrelated formatting: {0}")]
    UnsupportedSettings(PathBuf),
    #[error("unsupported fix: {0}")]
    Unsupported(String),
}

/// Build a preview for a V1 [`FixAction`] without modifying disk.
pub fn preview_fix(action: &FixAction) -> Result<FixPreview, FixError> {
    match action {
        FixAction::AddToGitignore { repo_root, pattern } => {
            let plan = plan_gitignore_fix(repo_root, pattern)?;
            Ok(FixPreview {
                target_file: plan.path.to_string_lossy().into_owned(),
                before_snippet: plan.before,
                after_snippet: plan.after,
            })
        }
        FixAction::AddClaudeDenyRule {
            settings_path,
            rule,
        } => {
            let plan = plan_claude_deny_fix(Path::new(settings_path), rule)?;
            Ok(FixPreview {
                target_file: plan.path.to_string_lossy().into_owned(),
                before_snippet: plan.before,
                after_snippet: plan.after,
            })
        }
        FixAction::MoveToKeyring {
            finding_id,
            service,
            account,
        } => Ok(FixPreview {
            target_file: format!("keyring://{service}/{account}"),
            before_snippet: format!(
                "Secret for finding {finding_id} is not stored in the OS keyring"
            ),
            after_snippet: format!(
                "Store secret for service '{service}' account '{account}' in the OS keyring (finding {finding_id})"
            ),
        }),
    }
}

/// Apply a V1 [`FixAction`], creating a `.bak` backup and writing atomically.
pub fn apply_fix(action: &FixAction) -> Result<(), FixError> {
    match action {
        FixAction::AddToGitignore { repo_root, pattern } => {
            let plan = plan_gitignore_fix(repo_root, pattern)?;
            if plan.changed {
                apply_planned_fix(&plan)?;
            }
            Ok(())
        }
        FixAction::AddClaudeDenyRule {
            settings_path,
            rule,
        } => {
            let plan = plan_claude_deny_fix(Path::new(settings_path), rule)?;
            if plan.changed {
                apply_planned_fix(&plan)?;
            }
            Ok(())
        }
        FixAction::MoveToKeyring {
            finding_id,
            service,
            account,
        } => Err(FixError::Unsupported(format!(
            "MoveToKeyring for finding {finding_id} (service '{service}', account '{account}') requires a raw secret value, which V1 never retains"
        ))),
    }
}

struct PlannedFix {
    path: PathBuf,
    before: String,
    after: String,
    changed: bool,
}

fn plan_gitignore_fix(repo_root: &str, pattern: &str) -> Result<PlannedFix, FixError> {
    let path = Path::new(repo_root).join(".gitignore");
    let (before, _) = read_optional_string(&path)?;
    let entry = pattern.trim();
    let already_present = before
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| line == entry);
    if entry.is_empty() || already_present {
        return Ok(PlannedFix {
            path,
            after: before.clone(),
            before,
            changed: false,
        });
    }

    let mut after = before.clone();
    if !after.is_empty() && !after.ends_with('\n') {
        after.push('\n');
    }
    after.push_str(entry);
    after.push('\n');
    Ok(PlannedFix {
        path,
        before,
        after,
        changed: true,
    })
}

fn plan_claude_deny_fix(path: &Path, rule: &str) -> Result<PlannedFix, FixError> {
    let (before, existed) = read_optional_string(path)?;
    let mut document: Value = if existed {
        serde_json::from_str(&before).map_err(|source| FixError::InvalidJson {
            path: path.to_path_buf(),
            source,
        })?
    } else {
        json!({})
    };
    let root = document
        .as_object_mut()
        .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;
    let permissions = root
        .entry("permissions".to_owned())
        .or_insert_with(|| json!({}));
    let permissions_object = permissions
        .as_object_mut()
        .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;
    let deny = permissions_object
        .entry("deny".to_owned())
        .or_insert_with(|| json!([]));
    let deny_array = deny
        .as_array_mut()
        .ok_or_else(|| FixError::InvalidDenyRules(path.to_path_buf()))?;

    if deny_array
        .iter()
        .any(|existing| existing.as_str() == Some(rule))
    {
        return Ok(PlannedFix {
            path: path.to_path_buf(),
            after: before.clone(),
            before,
            changed: false,
        });
    }

    deny_array.push(Value::String(rule.to_owned()));
    let mut after =
        serde_json::to_string_pretty(&document).map_err(|source| FixError::SerializeJson {
            path: path.to_path_buf(),
            source,
        })?;
    after.push('\n');
    Ok(PlannedFix {
        path: path.to_path_buf(),
        before,
        after,
        changed: true,
    })
}

fn read_optional_string(path: &Path) -> Result<(String, bool), FixError> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok((contents, true)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), false)),
        Err(source) => Err(FixError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn apply_planned_fix(plan: &PlannedFix) -> Result<(), FixError> {
    ensure_parent_directory(&plan.path)?;
    let backup_path = exact_backup_path(&plan.path);
    if plan.path.exists() {
        fs::copy(&plan.path, &backup_path).map_err(|source| FixError::Write {
            path: backup_path.clone(),
            source,
        })?;
    }
    write_atomic(&plan.path, plan.after.as_bytes())
}

fn ensure_parent_directory(path: &Path) -> Result<(), FixError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| FixError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn exact_backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".bak");
    PathBuf::from(backup)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), FixError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent).map_err(|source| FixError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    if let Ok(metadata) = fs::metadata(path) {
        temporary
            .as_file()
            .set_permissions(metadata.permissions())
            .map_err(|source| FixError::Write {
                path: path.to_path_buf(),
                source,
            })?;
    }
    temporary
        .write_all(contents)
        .map_err(|source| FixError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|source| FixError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    temporary.persist(path).map_err(|error| FixError::Write {
        path: path.to_path_buf(),
        source: error.error,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_gitignore_preview_and_apply_are_reversible_and_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path();
        let gitignore = repo_root.join(".gitignore");
        fs::write(&gitignore, "target/\n").unwrap();
        let action = FixAction::AddToGitignore {
            repo_root: repo_root.to_string_lossy().into_owned(),
            pattern: ".env*".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.target_file, gitignore.to_string_lossy());
        assert_eq!(preview.before_snippet, "target/\n");
        assert_eq!(preview.after_snippet, "target/\n.env*\n");
        assert_eq!(fs::read_to_string(&gitignore).unwrap(), "target/\n");

        apply_fix(&action).unwrap();
        assert_eq!(
            fs::read_to_string(&gitignore).unwrap(),
            preview.after_snippet
        );
        assert_eq!(
            fs::read_to_string(repo_root.join(".gitignore.bak")).unwrap(),
            "target/\n"
        );

        apply_fix(&action).unwrap();
        assert_eq!(fs::read_to_string(&gitignore).unwrap(), "target/\n.env*\n");
    }

    #[test]
    fn v1_claude_deny_preview_and_apply_create_missing_file() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join(".claude").join("settings.json");
        let action = FixAction::AddClaudeDenyRule {
            settings_path: settings.to_string_lossy().into_owned(),
            rule: "Read(.env*)".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.target_file, settings.to_string_lossy());
        assert_eq!(preview.before_snippet, "");
        let preview_json: Value = serde_json::from_str(&preview.after_snippet).unwrap();
        assert_eq!(
            preview_json["permissions"]["deny"],
            serde_json::json!(["Read(.env*)"])
        );
        assert!(!settings.exists());

        apply_fix(&action).unwrap();
        let applied: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            applied["permissions"]["deny"],
            serde_json::json!(["Read(.env*)"])
        );
        assert!(
            !directory
                .path()
                .join(".claude")
                .join("settings.json.bak")
                .exists()
        );

        apply_fix(&action).unwrap();
        let reapplied: Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            reapplied["permissions"]["deny"].as_array().unwrap().len(),
            1
        );
    }

    #[test]
    fn v1_claude_deny_preserves_existing_keys_and_creates_backup() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join("settings.json");
        let original = r#"{"theme":"dark","permissions":{"allow":["Read(src/**)"],"deny":["Read(secrets/**)"]}}"#;
        fs::write(&settings, original).unwrap();
        let action = FixAction::AddClaudeDenyRule {
            settings_path: settings.to_string_lossy().into_owned(),
            rule: "Read(.env*)".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.before_snippet, original);
        let preview_json: Value = serde_json::from_str(&preview.after_snippet).unwrap();
        assert_eq!(preview_json["theme"], "dark");
        assert_eq!(
            preview_json["permissions"]["allow"],
            serde_json::json!(["Read(src/**)"])
        );
        assert_eq!(
            preview_json["permissions"]["deny"],
            serde_json::json!(["Read(secrets/**)", "Read(.env*)"])
        );

        apply_fix(&action).unwrap();
        assert_eq!(
            fs::read_to_string(directory.path().join("settings.json.bak")).unwrap(),
            original
        );
        let applied: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(applied["theme"], "dark");
        assert_eq!(
            applied["permissions"]["allow"],
            serde_json::json!(["Read(src/**)"])
        );
        assert_eq!(
            applied["permissions"]["deny"],
            serde_json::json!(["Read(secrets/**)", "Read(.env*)"])
        );

        apply_fix(&action).unwrap();
        let reapplied: Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            reapplied["permissions"]["deny"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn v1_move_to_keyring_preview_is_clear_and_apply_is_unsupported() {
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-1".to_owned(),
            service: "openai".to_owned(),
            account: "work".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert!(preview.target_file.contains("openai"));
        assert!(preview.target_file.contains("work"));
        assert!(preview.after_snippet.contains("openai"));
        assert!(preview.after_snippet.contains("work"));
        assert!(!preview.after_snippet.contains("sk-"));

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::Unsupported(_)));
        assert!(
            error.to_string().contains("keyring") || error.to_string().contains("MoveToKeyring")
        );
    }
}
