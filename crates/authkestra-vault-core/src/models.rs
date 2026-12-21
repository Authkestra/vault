//! Shared domain models for Authkestra Vault.
//!
//! These types are the stable contract between the scanner, the metadata
//! store, and the desktop IPC layer. Raw secret values are never part of this
//! model: only SHA-256 fingerprints and masked previews.

use serde::{Deserialize, Serialize};

/// Default maximum file size inspected by the scanner (1 MiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 1_048_576;

/// How urgently a finding should be addressed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// What kind of exposure a finding represents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    ExposedEnvFile,
    HardcodedSecret,
    AgentConfigToken,
    PrivateKeyFile,
    CloudCredential,
}

/// A single masked credential finding.
///
/// `fingerprint` is the SHA-256 hex digest of the matched secret value; the
/// raw value is intentionally absent from this struct.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    /// SHA-256 hex of `file_path + ":" + line_number + ":" + rule_id + ":" + fingerprint + ":" + match_index`.
    pub id: String,
    /// SHA-256 hex of the matched secret value. Never the secret itself.
    pub fingerprint: String,
    pub file_path: String,
    pub line_number: Option<usize>,
    pub key_name: Option<String>,
    pub masked_preview: String,
    pub rule_id: String,
    pub severity: Severity,
    pub category: FindingCategory,
    pub is_git_ignored: bool,
    #[serde(default)]
    pub is_git_tracked: bool,
    pub snoozed: bool,
}

/// Input for a scoped scan.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanConfig {
    pub roots: Vec<String>,
    #[serde(default = "default_max_file_size_bytes")]
    pub max_file_size_bytes: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
        }
    }
}

/// A reversible protection action proposed for a finding.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FixAction {
    AddToGitignore {
        repo_root: String,
        pattern: String,
    },
    AddClaudeDenyRule {
        settings_path: String,
        rule: String,
    },
    MoveToKeyring {
        finding_id: String,
        file_path: String,
        line_number: Option<usize>,
        fingerprint: String,
        #[serde(default = "default_keyring_service")]
        service: String,
        account: String,
    },
}

/// A preview of the file change a [`FixAction`] would make.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FixPreview {
    pub target_file: String,
    pub before_snippet: String,
    pub after_snippet: String,
}

/// Non-sensitive metadata for a secret stored in the OS keyring.
///
/// Raw secret values are never stored in SQLite or returned by the store;
/// this record only tracks the keyring reference (`service`, `account`) and
/// optional context for display in the desktop Vault manager.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VaultSecretMeta {
    pub service: String,
    pub account: String,
    pub description: Option<String>,
    pub source_file: Option<String>,
    pub updated_at: String,
}

fn default_max_file_size_bytes() -> u64 {
    DEFAULT_MAX_FILE_SIZE_BYTES
}

fn default_keyring_service() -> String {
    crate::fixes::DEFAULT_KEYRING_SERVICE.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_config_defaults_to_one_mib() {
        let config = ScanConfig::default();
        assert!(config.roots.is_empty());
        assert_eq!(config.max_file_size_bytes, 1_048_576);
    }

    #[test]
    fn scan_config_accepts_missing_size_limit() {
        let config: ScanConfig = serde_json::from_str(r#"{"roots":["/tmp"]}"#).unwrap();
        assert_eq!(config.max_file_size_bytes, DEFAULT_MAX_FILE_SIZE_BYTES);
    }

    #[test]
    fn severity_and_category_serialize_as_frontend_names() {
        assert_eq!(serde_json::to_string(&Severity::High).unwrap(), r#""high""#);
        assert_eq!(
            serde_json::to_string(&FindingCategory::AgentConfigToken).unwrap(),
            r#""agent_config_token""#
        );
    }

    #[test]
    fn fix_action_serializes_with_action_tag() {
        let action = FixAction::AddToGitignore {
            repo_root: "/repo".to_owned(),
            pattern: ".env*".to_owned(),
        };
        let value = serde_json::to_value(action).unwrap();
        assert_eq!(value["action"], "add_to_gitignore");
        assert_eq!(value["repo_root"], "/repo");
    }
}
