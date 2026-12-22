# akv (Authkestra Vault)

`akv` scans local repositories and agent configs for exposed credentials, moves secrets into the OS keyring, and resolves keyring references in memory when running apps. Raw secret values never touch SQLite, logs, or UI diffs.

## What it does

- `crates/authkestra-vault-core`: scanning engine for `.env` files, agent configs (`.mcp.json`, `claude_desktop_config.json`, `.claude/settings.json`), AWS credentials, SSH private keys, and structured config files. Unignored or Git-tracked `.env` files are elevated to High severity. Skips dependency, build, and cache directories (`.git`, `node_modules`, `target`, `.turbo`, `.next`, `.nuxt`, `.cache`, `.parcel-cache`, `.vite`, `.svelte-kit`, `.gradle`, `dist`, `build`, `out`, `coverage`, `__pycache__`, `.venv`, `venv`), binary files, and files over 1 MiB.
- `apps/desktop`: Tauri v2 desktop app backed by the OS keyring (Secret Service on Linux, Keychain on macOS, Credential Manager on Windows). Left sidebar switches between **Scanner** and **Vault** and manages scan roots; center pane shows findings or the Vault metadata table; right docked inspector previews masked diffs before applying fixes.
- `crates/akv-cli`: `akv` CLI binary (`run`, `set`, `delete`, `scan`) that resolves `keyring://<service>/<account>` and `akv://<service>/<account>` values in memory for child processes.

## Installation

### Prebuilt releases

Download the installers and CLI archives for your platform from [GitHub Releases](https://github.com/Authkestra/vault/releases). Verify downloads against `SHA256SUMS.txt` before installing:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

**Debian / Ubuntu:**

```sh
sudo apt install ./akv_*.deb
```

The `.deb` package installs the desktop app, places the `akv` CLI at `/usr/bin/akv`, and pulls `libwebkit2gtk-4.1-0`, `libsecret-1-0`, and `libayatana-appindicator3-1`. `.rpm` packages also install `/usr/bin/akv`. If you use the `.AppImage` or want only the CLI, extract `akv-<tag>-x86_64-unknown-linux-gnu.tar.gz` into a directory on your `PATH`.

**macOS and Windows:**

Install the desktop bundle (`.dmg` on macOS, `.msi` or `.exe` on Windows), then extract the matching CLI archive onto your `PATH`:

- macOS arm64: `akv-<tag>-aarch64-apple-darwin.tar.gz`
- macOS x86_64: `akv-<tag>-x86_64-apple-darwin.tar.gz`
- Windows x86_64: `akv-<tag>-x86_64-pc-windows-msvc.zip`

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

## Quickstart

### 1. Scan a repository

Open the desktop app, select or add folders in the left sidebar, and click **Scan** (`Ctrl+R` or `Cmd+R`). From a terminal, run:

```sh
akv scan ~/projects/my-app
```

When no path is passed, `akv scan` scans the current directory (`.`). Output contains severity, location, key name, rule ID, Git status, and a masked preview.

### 2. Migrate a secret to the OS keyring

Select a finding in **Scanner** to open the right inspector, then choose **Move to OS keyring**. `akv` previews the masked diff, writes a `.bak` backup, stores the value in the OS keyring under service `akv`, and replaces the plaintext assignment with `keyring://akv/<account>`. Private key files are excluded from keyring migration. The same inspector offers `.gitignore` updates and `~/.claude/settings.json` `permissions.deny` rules.

From a terminal, store an entry directly (reads from a hidden prompt or piped stdin):

```sh
akv set OPENAI_API_KEY
akv set STRIPE_KEY --service custom
```

### 3. Manage entries in the Vault tab

Switch to **Vault** in the left sidebar to view metadata stored in SQLite (`service`, `account`, `description`, `source_file`, `updated_at`) without reading raw secret values back. From this tab you can:

- Copy a `keyring://<service>/<account>` reference to the clipboard.
- Add a new entry through a masked password input (`type="password"`).
- Rotate an existing entry's value in place while keeping its metadata.
- Delete an entry from both the OS keyring and SQLite after confirmation.

From a terminal:

```sh
akv delete OPENAI_API_KEY
akv delete STRIPE_KEY --service custom
```

### 4. Run apps with `akv run`

Replace plaintext values in `.env` with keyring references:

```sh
OPENAI_API_KEY=keyring://akv/OPENAI_API_KEY
STRIPE_KEY=akv://custom/STRIPE_KEY
```

Launch your process through `akv run`:

```sh
akv run -- npm run dev
akv run --env-file .env.local -- python app.py
```

`akv run` loads `./.env` (or `--env-file`) over the current environment, resolves `keyring://<service>/<account>` and `akv://<service>/<account>` entries in memory, and spawns the child process. Missing or malformed entries fail before launch with the variable name, service, and account without printing any resolved values.

## Security invariant

Raw secret values never enter SQLite, logs, error messages, or UI diffs.

- Findings record only a SHA-256 fingerprint and a masked preview.
- Keyring migration diffs in the inspector are built strictly from `finding.masked_preview` and the target `keyring://` URI.
- The frontend is bundled inside the desktop binary and makes no outbound network requests. There is no telemetry or cloud sync.

Local metadata lives in `<data_local_dir>/authkestra-vault/vault.db` across two tables:

- `findings_state`: `fingerprint`, `file_path`, `snoozed`, `updated_at`.
- `vault_secrets`: `service`, `account`, `description`, `source_file`, `updated_at`.

Neither table has a column for raw secret values.

## License

Authkestra Vault uses a split Open-Core license:

- Core library and CLI (`crates/authkestra-vault-core`, `crates/akv-cli`): `MIT OR Apache-2.0`
- Desktop application (`apps/desktop`): `FSL-1.1-MIT` (each version converts to MIT two years after release)

See [`LICENSE.md`](LICENSE.md) for details.
