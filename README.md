# akv (Authkestra Vault)

`akv` scans local repositories and agent configs for exposed credentials, moves secrets into the OS keyring, and resolves keyring references in memory when running apps. Raw secret values never enter SQLite, logs, error messages, or keyring migration diffs.

## What it does

- `crates/authkestra-vault-core`: scanning engine for `.env` files, agent configs (`.mcp.json`, `claude_desktop_config.json`, `.claude/settings.json`), AWS credentials, SSH private keys, and structured config files. Unignored or Git-tracked `.env` files are elevated to High severity. Skips dependency, build, and cache directories (`.git`, `node_modules`, `target`, `.turbo`, `.next`, `.nuxt`, `.cache`, `.parcel-cache`, `.vite`, `.svelte-kit`, `.gradle`, `dist`, `build`, `out`, `coverage`, `__pycache__`, `.venv`, `venv`), binary files, and files over 1 MiB.
- `apps/desktop`: Tauri v2 desktop app backed by the OS keyring (Secret Service on Linux, Keychain on macOS, Credential Manager on Windows). Left sidebar switches between **Scanner** and **Vault** and manages scan roots; center pane shows findings or the Vault metadata table; right docked inspector previews masked diffs before applying fixes.
- `crates/akv-cli`: `akv` CLI binary (`run`, `set`, `delete`, `scan`, `mcp`, `hook pre-tool-use`) that resolves `keyring://<service>/<account>` and `akv://<service>/<account>` values in memory for child processes.

## Installation

### Prebuilt releases

Download the installers and CLI archives for your platform from [GitHub Releases](https://github.com/Authkestra/vault/releases). Verify each downloaded file explicitly against `SHA256SUMS.txt` before installing:

```sh
# Linux (replace with the downloaded filename)
grep -E "  akv_0\.1\.0_amd64\.deb$" SHA256SUMS.txt | sha256sum -c -
# macOS
grep -E "  akv-v0\.1\.0-aarch64-apple-darwin\.tar\.gz$" SHA256SUMS.txt | shasum -a 256 -c -
```

Confirm the command prints `<filename>: OK` for every file you downloaded. Missing manifest entries cause `sha256sum` / `shasum` to exit non-zero.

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

### Code signing

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

SignPath Foundation approval for Windows release artifacts (`.msi`, `-setup.exe`, and `akv.exe`) is currently in progress. See [`CODE_SIGNING.md`](CODE_SIGNING.md) for artifact scope, build provenance, team roles, privacy details, and reporting instructions.

### Install the CLI with cargo-binstall

`akv-cli` is not published to crates.io, so install it from the repository with [cargo-binstall](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall --git https://github.com/Authkestra/vault akv-cli
```

### Homebrew and Scoop

Manifests live in [`packaging/`](packaging) and are published to `Authkestra/homebrew-tap` and `Authkestra/scoop-bucket`:

```sh
brew install authkestra/tap/akv
scoop bucket add authkestra https://github.com/Authkestra/scoop-bucket
scoop install akv
```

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

To block commits that would stage an exposed secret, add this executable pre-commit hook at `.git/hooks/pre-commit`:

```sh
#!/bin/sh
exec akv scan --staged --fail-on medium
```

In CI, run:

```sh
akv scan . --fail-on medium
```

`--fail-on <low|medium|high>` exits `1` when any finding is at or above that severity; without it, `akv scan` exits `0`. Scan errors exit `2`. `--staged` scans the staged Git index instead of the working tree, cannot be combined with explicit paths, and exits `2` outside a Git repository.

### 2. Migrate a secret to the OS keyring

Select a finding in **Scanner** to open the right inspector, then choose **Move to OS keyring**. `akv` previews the masked diff, stores the value in the OS keyring under service `akv`, verifies it can read the value back, and atomically replaces the plaintext assignment with `keyring://akv/<account>` without writing a `.bak` backup. Private key files are excluded from keyring migration. The same inspector offers `.gitignore` updates and `~/.claude/settings.json` `permissions.deny` rules, which still write a `.bak` backup before modifying the file.

Older versions wrote a `.bak` backup next to migrated files. `akv` does not delete existing `.bak` files; delete any `.bak` files left behind by older versions after confirming the migration, especially before committing, because they retain the original plaintext.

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

`akv delete` removes only the OS keyring entry and does not update the desktop app's SQLite metadata table. Entries tracked in Vault stay listed there until deleted from the Vault tab.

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

`akv run` loads `./.env` (or `--env-file`) over the current environment, resolves `keyring://<service>/<account>` and `akv://<service>/<account>` entries in memory, and spawns the child process. Missing entries fail before launch with the variable name, service, and account; malformed references report the variable name and expected URI format. Neither error prints any resolved values.

### 5. Expose scanning to MCP clients with `akv mcp`

`akv mcp` runs a stdio Model Context Protocol server exposing one `scan` tool. The optional `path` argument defaults to `.`; paths are canonicalized and must stay inside the server's working directory, and scan and Git ignore reads are confined to that directory. Results include only the relative file path, line, key name, rule ID, and severity — never raw secrets, masked previews, or fingerprints; detected credential patterns in file paths or key names are redacted.

Add it to an MCP client configuration, for example:

```json
{
  "mcpServers": {
    "akv": {
      "command": "akv",
      "args": ["mcp"]
    }
  }
}
```

The server speaks JSON-RPC 2.0 with one message per line on stdin/stdout and writes nothing else to stdout.

### 6. Block agent access to secret files

Add a Claude Code `PreToolUse` hook to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Edit|Write|Grep|Glob|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "akv hook pre-tool-use"
          }
        ]
      }
    ]
  }
}
```

`akv hook pre-tool-use` reads the hook payload from stdin. It exits `2` with an `akv hook: ...` reason on stderr when a file tool targets an env or private key file, or when a `Bash` command references one (for example `.env`, `.env.local`, `.env.bak`, `id_rsa`, `id_ed25519`, or `.pem`); safe files such as `.env.example` are allowed. Malformed input also exits `2`.

This hook is best-effort: it only inspects the tool input it receives, and a shell command can bypass it (for example by constructing a filename at runtime or running a script). `akv` never edits user settings automatically. If Claude Code cannot find `akv`, the tool call goes ahead unprotected because only exit code `2` blocks; use the full path to `akv` in the hook config to avoid that. Keep OS filesystem permissions and `akv scan` checks in place.

## Security invariant

Raw secret values never enter SQLite, logs, error messages, or keyring migration diffs.

- Findings record only a SHA-256 fingerprint and a masked preview.
- Keyring migration diffs in the inspector are built strictly from `finding.masked_preview` and the target `keyring://` URI.
- Previews for `.gitignore` and `~/.claude/settings.json` edits display the target file's existing contents so you can inspect the exact patch before applying it.
- The frontend is bundled inside the desktop binary and makes no outbound network requests. There is no telemetry or cloud sync.

Local metadata lives in `<data_local_dir>/authkestra-vault/vault.db` across two tables:

- `findings_state`: `fingerprint`, `file_path`, `snoozed`, `updated_at`.
- `vault_secrets`: `service`, `account`, `description`, `source_file`, `updated_at`.

Neither table has a column for raw secret values.

## License

Authkestra Vault (core library, CLI, desktop application, and website) is licensed under the Apache License, Version 2.0.

See [`LICENSE`](LICENSE) for the full text.
