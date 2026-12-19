# Authkestra Vault (V1) — Master Implementation Plan

> **Repository source of truth.** This `PLAN.md` in the repository root takes precedence over the existing code.
> Where the current code conflicts with the workspace structure, public APIs, types, or behavior described here, follow this plan and refactor or replace the existing code to match it.
> Do not preserve legacy modules, exports, file layouts, or UI structure solely for compatibility with the pre-plan code.

## Global Rules for the Coding Agent
1. **Work strictly one phase at a time.** Run the phase's verification command before moving on.
2. **Plan Wins Over Existing Code:** When `PLAN.md` and the current implementation disagree, the plan is authoritative. Migrate or replace the existing code rather than letting it redefine the plan's contracts, structure, or behavior.
3. **Zero-Leakage Invariant:** NEVER write, log, or persist raw secret values into SQLite, stdout logs, or panic messages. Only store `SHA-256` fingerprints and masked previews (e.g., `sk-proj-...8f2a`).
4. **Non-Destructive Edits:** Any automated fix that modifies a user file (`.gitignore`, `.mcp.json`, Claude Code settings) MUST first generate a diff/preview and create a `.bak` backup or write atomically.
5. **100% Local-First:** No telemetry, no external HTTP calls, no cloud dependencies.

---

## Target Workspace Structure
```text
authkestra-vault/
├── Cargo.toml                        # Workspace root
├── crates/
│   └── authkestra-vault-core/
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs                # Public API exports
│           ├── models.rs             # Finding, Severity, ScanConfig, FixPreview
│           ├── rules.rs              # Regexes, prefixes, Shannon entropy, false-positive filters
│           ├── scanner.rs            # Directory walker (`ignore`) + streaming callback
│           ├── git.rs                # Check if a file is tracked or ignored by Git
│           ├── store.rs              # SQLite metadata & snooze persistence (NO raw secrets)
│           ├── keyring_store.rs      # OS Keyring wrapper (with mock backend for tests)
│           └── fixes.rs              # One-click fix generators (.gitignore, Claude deny rules, keyring)
└── apps/
    └── desktop/                      # Tauri v2 app (React + TypeScript + Tailwind)
        ├── package.json
        ├── src/
        │   ├── App.tsx
        │   ├── types.ts              # Mirrors Rust IPC models
        │   └── components/
        │       ├── ScopeSelector.tsx # Confirm scan roots (~/dev, ~/.claude, etc.)
        │       ├── FindingsList.tsx  # Grouped by High / Medium / Low with masked toggle
        │       └── FixDrawer.tsx     # Preview diff + Apply / Snooze buttons
        └── src-tauri/
            ├── Cargo.toml
            ├── tauri.conf.json
            ├── capabilities/
            │   └── default.json      # Tauri v2 permissions
            └── src/
                ├── main.rs
                ├── lib.rs            # Tauri builder, state, plugin init
                └── commands.rs       # #[tauri::command] IPC handlers

```

---

## Phase 1: Workspace Scaffold & Core Domain Models

**Goal:** Set up the Cargo workspace and define all shared Rust types so later phases compile cleanly.

### Tasks

1. Create root `Cargo.toml` with **only** `crates/authkestra-vault-core` in `workspace.members` for now:
   ```toml
   [workspace]
   resolver = "2"
   members = ["crates/authkestra-vault-core"]
   ```

   *(Do NOT add `apps/desktop/src-tauri` to `workspace.members` until Phase 5 creates/migrates it.)*
2. Create `crates/authkestra-vault-core/Cargo.toml` with dependencies:
* `serde = { version = "1", features = ["derive"] }`
* `serde_json = "1"`
* `ignore = "0.4"`
* `regex = "1"`
* `sha2 = "0.10"`
* `hex = "0.4"`
* `rusqlite = { version = "0.32", features = ["bundled"] }`
* `keyring = { version = "3", features = ["apple-native", "windows-native", "sync-secret-service", "vendored"] }` (`vendored` statically builds libdbus when it is not installed system-wide)
* `thiserror = "2"`
* `dirs = "5"`
* `chrono = { version = "0.4", features = ["serde"] }`
* Dev-dependencies: `tempfile = "3"`


3. In `crates/authkestra-vault-core/src/models.rs`, define and derive `Debug, Clone, Serialize, Deserialize`:
* `Severity`: `High`, `Medium`, `Low`
* `FindingCategory`: `ExposedEnvFile`, `HardcodedSecret`, `AgentConfigToken`, `PrivateKeyFile`, `CloudCredential`
* `Finding`:
* `id: String` (SHA-256 hex of `file_path + ":" + line_number + ":" + rule_id`)
* `fingerprint: String` (SHA-256 hex of the matched secret value — NEVER store the raw secret)
* `file_path: String`
* `line_number: Option<usize>`
* `key_name: Option<String>` (e.g., `OPENAI_API_KEY`)
* `masked_preview: String` (e.g., `sk-proj-...8f2a` or `[PRIVATE KEY]`)
* `rule_id: String`
* `severity: Severity`
* `category: FindingCategory`
* `is_git_ignored: bool`
* `snoozed: bool`


* `ScanConfig`: `roots: Vec<String>`, `max_file_size_bytes: u64` (default `1_048_576` = 1MB)
* `FixAction`: `AddToGitignore { repo_root: String, pattern: String }`, `AddClaudeDenyRule { settings_path: String, rule: String }`, `MoveToKeyring { finding_id: String, service: String, account: String }`
* `FixPreview`: `target_file: String`, `before_snippet: String`, `after_snippet: String`


* Re-export the model types from `crates/authkestra-vault-core/src/lib.rs` as the canonical public API (`Finding`, `Severity`, `FindingCategory`, `ScanConfig`, `FixAction`, `FixPreview`). Any pre-plan modules that remain temporarily must adapt behind legacy aliases rather than overriding these names.



### Verification

Run: `cargo check -p authkestra-vault-core`

---

## Phase 2: Detection Rules & False-Positive Engine (`rules.rs`)

**Goal:** Build a deterministic, low-noise secret detector.

### Tasks

1. Implement `mask_secret(raw: &str) -> String`:
* If length <= 8, return `"****"`.
* Otherwise, keep first 4–7 chars (or prefix before `-`/`_`) + `"..."` + last 4 chars.


2. Implement `shannon_entropy(s: &str) -> f64`.
3. Implement `is_placeholder(val: &str) -> bool` to reject false positives:
* Case-insensitive matches containing: `example`, `placeholder`, `changeme`, `your_api_key`, `xxxx`, `dummy`, `test_key`, `<`, `>`, `${`, `process.env`.


4. Implement compiled regex rules (`OnceLock<Vec<Rule>>`):
* `openai-key`: `sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}` -> `High`
* `anthropic-key`: `sk-ant-api03-[A-Za-z0-9_-]{20,}` -> `High`
* `stripe-live`: `sk_live_[0-9a-zA-Z]{24,}` -> `High`
* `aws-access-key`: `AKIA[0-9A-Z]{16}` -> `High`
* `github-pat`: `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}` -> `High`
* `slack-token`: `xox[baprs]-[0-9A-Za-z-]{10,}` -> `High`
* `private-key-header`: `-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----` -> `High`
* `generic-env-secret`: Inside `.env*` or agent JSON configs, match keys containing `KEY`, `SECRET`, `TOKEN`, `PASSWORD` with non-placeholder values >= 16 chars and Shannon entropy >= 3.5 -> `Medium` (or `Low` if inside `.env.example`).


5. Write unit tests in `rules.rs` verifying:
* Real-looking dummy keys are caught and properly masked.
* `OPENAI_API_KEY=your_api_key_here` is ignored.
* `mask_secret` never returns the full secret.

### Verification

Run: `cargo test -p authkestra-vault-core rules`

---

## Phase 3: Fast Scoped Scanner & Git Hygiene (`scanner.rs`, `git.rs`)

**Goal:** Walk user directories quickly without hanging on `node_modules` or binary files, and detect whether `.env` files are Git-ignored.

### Tasks

1. In `git.rs`, implement `check_git_ignored(path: &Path) -> bool`:
* Walk up to find `.git` directory. If none, return `true` (not in a git repo).
* Run `git check-ignore -q <path>` via `std::process::Command` (timeout-safe) or parse `.gitignore` with `ignore::gitignore::Gitignore`. Return `true` if ignored, `false` if exposed.


2. In `scanner.rs`, implement `scan_directories<F>(config: &ScanConfig, on_finding: F)` where `F: FnMut(Finding)`:
* Use `ignore::WalkBuilder` with `.git_ignore(false)` and `.hidden(false)` so `.env`, `.claude`, `.mcp.json`, and `~/.ssh` ARE scanned.
* Hard-skip noisy directories by name: `.git`, `node_modules`, `target`, `dist`, `build`, `.next`, `.venv`, `venv`, `__pycache__`, `.cache`.
* Skip files larger than `config.max_file_size_bytes` and skip binary files (check first 512 bytes for null byte `\0`).
* Target files to inspect line-by-line:
* Filename starts with `.env`
* Filename is `.mcp.json`, `claude_desktop_config.json`, `settings.json` (inside `.claude`), `credentials` (inside `.aws`)
* Extensions: `.json`, `.toml`, `.yaml`, `.yml`, `.pem`, `.key`


* If a `.env` file is NOT git-ignored inside a git repo, elevate its severity to `High`.


3. Write integration tests using `tempfile::tempdir()` with fake `.env`, `.mcp.json`, and `node_modules/` directories.

### Verification

Run: `cargo test -p authkestra-vault-core scanner`

---

## Phase 4: SQLite Metadata Store, OS Keyring & One-Click Fixes (`store.rs`, `keyring_store.rs`, `fixes.rs`)

**Goal:** Persist snooze state safely and implement reversible fixes.

### Tasks

1. In `store.rs`:
* Open SQLite DB at `dirs::data_local_dir()/authkestra-vault/vault.db`.
* Create table `findings_state (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, snoozed INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)`.
* Implement `set_snoozed(id, fingerprint, snoozed)` and `is_snoozed(id) -> bool`.
* **Rule:** Never create a column for raw secret values.


2. In `keyring_store.rs`:
* Wrap `keyring::Entry::new(service, account)` with `set_password`, `get_password`, `delete_credential`.
* Ensure unit tests use `keyring::mock::default_credential_builder()` so tests pass in headless/CI environments without touching the real OS keyring.


3. In `fixes.rs`:
* `preview_gitignore_fix(repo_root, pattern) -> FixPreview` & `apply_gitignore_fix(...)`: Appends pattern (e.g., `.env*`) to `.gitignore` if not already present, creating `.gitignore.bak` first.
* `preview_claude_deny_fix(settings_path, rule) -> FixPreview` & `apply_claude_deny_fix(...)`: Safely parses `~/.claude/settings.json` (creating it if missing), inserts `"Read(.env*)"` / `"Read(~/.ssh/*)"` into `permissions.deny` array without clobbering existing keys, and writes atomically.
* Write unit tests for both fix functions using `tempfile`.

### Verification

Run: `cargo test -p authkestra-vault-core`

---

## Phase 5: Tauri v2 Backend & Streaming IPC (`apps/desktop/src-tauri`)

**Goal:** Wire `authkestra-vault-core` into a Tauri v2 desktop app with real-time streaming scan results.

### Tasks

1. **Migrate existing `apps/desktop` to standard Tauri v2 + React/Vite/Tailwind layout:**
   - Move the existing Rust crate (`apps/desktop/Cargo.toml`, `apps/desktop/src/`, `apps/desktop/tauri.conf.json`, `apps/desktop/build.rs`, `apps/desktop/icons/`) into `apps/desktop/src-tauri/`.
   - Remove the old vanilla JS frontend files in `apps/desktop/` and scaffold a React + TypeScript + Vite + TailwindCSS frontend at `apps/desktop/` (`package.json`, `vite.config.ts`, `index.html`, `src/`).
   - Update `apps/desktop/src-tauri/tauri.conf.json` so `build.frontendDist` points to `../dist` and `build.devUrl` points to `http://localhost:5173`.
   - Update root `Cargo.toml` to add `"apps/desktop/src-tauri"` to `workspace.members`, and add `authkestra-vault-core = { path = "../../../crates/authkestra-vault-core" }` to `apps/desktop/src-tauri/Cargo.toml`.
2. Configure `src-tauri/capabilities/default.json` with core window and event permissions.
3. In `src-tauri/src/commands.rs`, expose these `#[tauri::command]` functions:
* `get_default_scan_roots() -> Vec<String>` (returns existing paths among `~/dev`, `~/projects`, `~/workspace`, `~/.claude`, `~/.aws`, `~/.ssh`).
* `start_scan(config: ScanConfig, on_event: tauri::ipc::Channel<ScanEvent>) -> Result<(), String>`:
* Run `authkestra_vault_core::scanner::scan_directories` on a background thread (`tokio::task::spawn_blocking`).
* Stream `ScanEvent::Finding(Finding)` and `ScanEvent::Finished { total: usize }` through the Tauri `Channel`.


* `snooze_finding(id: String, fingerprint: String, snoozed: bool) -> Result<(), String>`
* `preview_fix(action: FixAction) -> Result<FixPreview, String>`
* `apply_fix(action: FixAction) -> Result<(), String>`


4. Register all commands in `src-tauri/src/lib.rs` via `tauri::generate_handler![...]`.

### Verification

Run: `cargo check --workspace`

---

## Phase 6: Desktop UI (Non-Disruptive Findings Dashboard)

**Goal:** Build a clean, fast UI that delivers the 10-second "aha" moment.

### Tasks

1. **`ScopeSelector.tsx`**: Shows detected default directories as toggleable chips + an "Add Folder" input + a prominent **"Scan Now"** button.
2. **`FindingsList.tsx`**:
* Subscribes to the Tauri `Channel` stream so findings appear immediately as they are found.
* Groups findings into **High**, **Medium**, and **Low** tabs/sections with counts.
* Displays file path, line number, key name, and `masked_preview` (never raw secrets).
* Includes a **"Snooze"** button and a **"Fix"** button on each finding.


3. **`FixDrawer.tsx`**:
* Calls `preview_fix` when the user clicks "Fix".
* Shows a clear Before / After diff of the file change.
* Clicking **"Apply Fix"** calls `apply_fix`, shows a success toast, and marks the finding resolved.


### Verification

Run: `npm run build` inside `apps/desktop` and `cargo tauri dev` to test an end-to-end scan on a dummy test folder.

---

### Why this structure works well with a lighter model
* **Tauri v2 `Channel` streaming:** Using `tauri::ipc::Channel` instead of ad-hoc global events keeps the Rust-to-frontend streaming contract strictly typed and prevents memory leaks from forgotten event listeners.
* **Synchronous `keyring` v3 + mock store:** Specifying `keyring` v3 with `sync-secret-service` avoids async runtime mismatches on Linux, and using its built-in mock store ensures the agent's unit tests actually pass without failing on D-Bus.
* **Explicit Tauri v2 capabilities:** Reminding the agent to configure `capabilities/default.json` prevents the most common Tauri v2 permission error where commands fail silently at runtime.
