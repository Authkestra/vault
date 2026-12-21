# akv (Authkestra Vault)

`akv` is a local-first secret scanner, OS keyring vault manager, and CLI runner. It finds exposed credentials in local repositories and agent configs, moves secrets into the OS keyring, and injects them into child processes in memory at runtime. Raw secret values never enter SQLite, logs, or scan findings.

## Workspace

- `crates/authkestra-vault-core`: scanning engine, regex and entropy rules, Git tracked/ignored checks, SQLite metadata store, OS keyring wrapper, and reversible file fixes.
- `crates/akv-cli`: the `akv` CLI binary (`run`, `set`, `delete`, `scan`).
- `apps/desktop`: Tauri v2 desktop application with a React and TypeScript interface.

## Installation

### Prebuilt releases

Download the artifacts for your platform from GitHub Releases.

**Debian / Ubuntu:**

```sh
sudo apt install ./akv_*.deb
```

The `.deb` package installs the desktop app, places the `akv` CLI at `/usr/bin/akv`, and pulls in the required runtime libraries (`libwebkit2gtk-4.1-0`, `libsecret-1-0`, and `libayatana-appindicator3-1`). `.rpm` packages also include `/usr/bin/akv`. If you use the `.AppImage` or want only the CLI, extract `akv-<tag>-x86_64-unknown-linux-gnu.tar.gz` into a directory on your `PATH`.

**macOS and Windows:**

Install the desktop bundle (`.dmg` on macOS, `.msi` or `.exe` on Windows), then extract the matching `akv-<tag>-<target>.tar.gz` (macOS) or `akv-<tag>-x86_64-pc-windows-msvc.zip` (Windows) archive onto your `PATH`.

### From source

Requirements: Rust `1.89+`, Node.js `22+`, and the native Tauri v2 prerequisites for your OS. On Debian or Ubuntu:

```sh
sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf libxdo-dev
```

Install the `akv` CLI:

```sh
cargo install --path crates/akv-cli --locked
```

Run the desktop app in development mode:

```sh
cd apps/desktop && npm ci && npm run tauri dev
```

Run the workspace test suite:

```sh
cargo test --workspace --locked
```

## Desktop UI

The header switches between two views: **Scanner** and **Vault**.

### Scanner

Scanner detects common local roots that exist on disk (`~/dev`, `~/projects`, `~/workspace`, `~/.claude`, `~/.aws`, `~/.ssh`) and lets you add custom folders. It skips noisy directories (`node_modules`, `target`, `.git`, `dist`, `build`, `.next`, `.venv`, `venv`, `__pycache__`, `.cache`), binary files, and files larger than 1 MiB.

Findings stream into the UI as they are discovered, grouped under High, Medium, and Low severity. Unignored or Git-tracked `.env` files are elevated to High. Each finding can be snoozed or opened in the Fix drawer, which previews a diff before writing a `.bak` backup and applying one of three actions:

- Add the file pattern to the repository `.gitignore`.
- Add a matching rule to `permissions.deny` in `~/.claude/settings.json` without rewriting unrelated keys.
- Move the secret into the OS keyring under `akv` and replace the value with a `keyring://akv/<account>` reference. (Private key files are excluded from keyring migration.)

### Vault

Vault lists metadata for entries stored in the OS keyring: `service`, `account`, optional `description`, `source_file` (when migrated from Scanner), and `updated_at`. No secret values are read back or displayed. From this tab you can:

- Copy a `keyring://<service>/<account>` reference to the clipboard.
- Add a new entry through a masked password input (`type="password"`).
- Rotate an existing entry's value in place while keeping its metadata.
- Delete an entry from both the OS keyring and the local metadata store after confirmation.

## CLI usage

### Run an app with secrets resolved in memory

Replace plaintext values in `.env` with keyring references:

```sh
OPENAI_API_KEY=keyring://akv/OPENAI_API_KEY
STRIPE_KEY=akv://custom/STRIPE_KEY
```

Launch your command through `akv run`:

```sh
akv run -- npm run dev
akv run --env-file .env.local -- python app.py
```

`akv run` loads `./.env` (or the file passed to `--env-file`) over the current environment, resolves `keyring://<service>/<account>` and `akv://<service>/<account>` values from the OS keyring in memory, and spawns the child process. Missing entries fail with the variable name, service, and account without printing any resolved values.

### Manage entries and scan from a terminal

```sh
akv set OPENAI_API_KEY
akv set STRIPE_KEY --service custom
akv delete OPENAI_API_KEY
akv scan ~/dev
```

`akv set` reads the secret from stdin or a hidden terminal prompt. `akv scan` prints masked findings and defaults to the current directory when no path is given.

## Local-only behavior

The frontend is bundled into the desktop binary and makes no outbound network requests. There is no telemetry or cloud sync.

Metadata is stored in SQLite at `<data_local_dir>/authkestra-vault/vault.db` across two tables:

- `findings_state`: `fingerprint` (SHA-256 hex), `file_path`, `snoozed`, `updated_at`.
- `vault_secrets`: `service`, `account`, `description`, `source_file`, `updated_at`.

Neither table has a column for raw secret values.

## License

Authkestra Vault uses a split Open-Core license. `crates/authkestra-vault-core` and `crates/akv-cli` are dual-licensed under `MIT OR Apache-2.0`. The desktop application in `apps/desktop` is licensed under `FSL-1.1-MIT`. See [`LICENSE.md`](LICENSE.md) for details.
