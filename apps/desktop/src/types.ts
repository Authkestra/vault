// Mirrors the Rust IPC models in `crates/authkestra-vault-core/src/models.rs`
// and `apps/desktop/src-tauri/src/commands.rs`. Keep these in sync with the
// serde representations: raw secret values are never part of this contract.

export type Severity = "high" | "medium" | "low";

export type FindingCategory =
  | "exposed_env_file"
  | "hardcoded_secret"
  | "agent_config_token"
  | "private_key_file"
  | "cloud_credential";

export interface Finding {
  /** SHA-256 hex of `file_path + ":" + line_number + ":" + rule_id + ":" + fingerprint + ":" + match_index`. */
  id: string;
  /** SHA-256 hex of the matched secret value. Never the secret itself. */
  fingerprint: string;
  file_path: string;
  line_number: number | null;
  key_name: string | null;
  /** Masked preview such as `sk-proj-...8f2a`; never the raw secret. */
  masked_preview: string;
  rule_id: string;
  severity: Severity;
  category: FindingCategory;
  is_git_ignored: boolean;
  is_git_tracked: boolean;
  snoozed: boolean;
}

export interface ScanConfig {
  roots: string[];
  /** Defaults to 1 MiB (1_048_576 bytes) in Rust. */
  max_file_size_bytes: number;
}

export type FixKind =
  | "add_to_gitignore"
  | "add_claude_deny_rule"
  | "move_to_keyring";

export interface FixRequest {
  finding_id: string;
  kind: FixKind;
}

export interface FixPreview {
  target_file: string;
  before_snippet: string;
  after_snippet: string;
}

/** Metadata for a migrated keyring entry whose SQLite record needs retry. */
export interface PendingVaultMeta {
  service: string;
  account: string;
  source_file: string;
}

/** Result returned by `apply_fix`. */
export interface ApplyFixResult {
  warning?: string;
  pending_vault_meta?: PendingVaultMeta;
}

/** Non-sensitive metadata for an OS keyring secret shown in the Vault tab. */
export interface VaultSecretMeta {
  service: string;
  account: string;
  description: string | null;
  source_file: string | null;
  updated_at: string;
}

/** Result returned by `check_keyring_status`. */
export interface KeyringStatus {
  available: boolean;
  detail?: string;
}

/** Events streamed through the `start_scan` Tauri channel. */
export type ScanEvent =
  | { event: "finding"; data: Finding }
  | { event: "finished"; data: { total: number } };
