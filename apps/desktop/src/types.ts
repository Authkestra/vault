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
  /** SHA-256 hex of `file_path + ":" + line_number + ":" + rule_id`. */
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
  snoozed: boolean;
}

export interface ScanConfig {
  roots: string[];
  /** Defaults to 1 MiB (1_048_576 bytes) in Rust. */
  max_file_size_bytes: number;
}

export type FixAction =
  | { action: "add_to_gitignore"; repo_root: string; pattern: string }
  | { action: "add_claude_deny_rule"; settings_path: string; rule: string }
  | { action: "move_to_keyring"; finding_id: string; service: string; account: string };

export interface FixPreview {
  target_file: string;
  before_snippet: string;
  after_snippet: string;
}

/** Events streamed through the `start_scan` Tauri channel. */
export type ScanEvent =
  | { event: "finding"; data: Finding }
  | { event: "finished"; data: { total: number } };
