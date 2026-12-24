# akv follow-up implementation plan (for an OpenCode agent)

Follow-up plan to the V1 master plan in [`PLAN.md`](./PLAN.md).

Repo: `Authkestra/vault`, base branch `master`, Rust 1.89+, edition 2024.
Written against `master` at `aaa1f01` (PR #14, MCP rewiring, already merged).

## Rules for the agent
- Do ONE task per session and per PR, in the order below.
- Start every task with `git fetch origin && git checkout -b <branch> origin/master`.
- Read every file listed in a task before editing. If the code does not match this plan, stop and report it.
- Write the tests first, run them, see them fail, then implement.
- Never print, log, or return a raw secret or its fingerprint in any new output.
- Tests use the mock keyring (`keyring_store::test_support::use_mock_keyring`), never the real one. Use unique `service`/`account` pairs per test so parallel tests do not collide.
- No new dependencies unless the task names them.
- Before finishing, all must pass:
  - `cargo fmt --check`
  - `cargo clippy -p authkestra-vault-core -p akv-cli --all-targets -- -D warnings`
  - `cargo test -p authkestra-vault-core -p akv-cli`
  - For Task 1 only (touches frontend): `cd apps/desktop && npx tsc --noEmit && npm run build`
- Commit messages follow Conventional Commits (`feat(cli): ...`, `fix(core): ...`).

---

## Task 1: no plaintext backup after keyring migration
Branch: `fix/no-plaintext-backup`
Files:
- `crates/authkestra-vault-core/src/fixes.rs`
- `crates/authkestra-vault-core/src/scanner.rs`
- `apps/desktop/src/components/FixDrawer.tsx`
- `site/src/components/InteractiveInspector.astro`
- `README.md`

Decision: `MoveToKeyring` writes no `.bak` (the value is recoverable from the keyring). `AddToGitignore` and `AddClaudeDenyRule` keep their backups.

1. In `apply_move_to_keyring`, after `set_secret`, read the entry back with `get_secret` and compare fingerprints. If it differs or is missing, return an error and leave the file unchanged. Add a `FixError` variant if none fits.
2. Replace its `apply_planned_fix(...)` call with `write_atomic(path, after.as_bytes())`. Do not change `apply_planned_fix`.
3. Do not delete `.bak` files that already exist.
4. In `scanner.rs`, update `classify_file` to strip a trailing `.bak` suffix via `strip_suffix(".bak")` before matching, so `.env.bak`, `.mcp.json.bak`, and `id_rsa.bak` are classified like their original names. Add a unit test.
5. Search for `.bak` in `FixDrawer.tsx`, `InteractiveInspector.astro`, and `README.md`. Update every text that promises a `.bak` for keyring migration; keep the text for the other two fixes.
6. In `README.md`, tell users to delete any `.bak` files left behind by older versions.

Tests:
- After migration, no `<file>.bak` exists and the keyring holds the value.
- `gitignore` and deny-rule tests still pass.
- Update old assertions that expect a backup for migration only.

Done when: all Rust and desktop frontend checks pass and the README includes the cleanup note.

---

## Task 2: CI mode and pre-commit hook
Branch: `feat/scan-ci`
Files:
- `crates/akv-cli/src/main.rs`
- `crates/akv-cli/src/scan.rs` (new)
- `crates/akv-cli/Cargo.toml` (move `tempfile` from `[dev-dependencies]` to `[dependencies]`)
- `README.md`

1. Move `scan_command` and `format_finding_line` into `scan.rs`.
2. Add `--fail-on <low|medium|high>`. Exit `1` if any finding is at or above that severity. Without the flag, keep exit `0`. Scan errors exit `2`.
3. Add `--staged`. It must scan the STAGED content, not the working tree:
   - Reject `--staged` combined with explicit paths (exit `2`).
   - If not inside a Git repository, exit `2` with a clear message on stderr.
   - List staged files with `git diff --cached --name-only --diff-filter=ACMR -z`.
   - For each path, run `git show :<path>`, create parent directories in a temp dir (`fs::create_dir_all`), and write `output.stdout` as raw bytes (`fs::write`) without converting to UTF-8 (so staged binary files do not crash the hook).
   - Scan the temp directory with `scan_directories`, then report the original relative paths.
4. README: add a `.git/hooks/pre-commit` snippet (`exec akv scan --staged --fail-on medium`) and a CI step (`akv scan . --fail-on medium`).

Tests:
- Exit code per `--fail-on` threshold (`low`, `medium`, `high`, and omitted).
- A staged secret removed only from the working copy is still reported.
- An unstaged secret is not reported.
- Staged files in nested subdirectories, with spaces in their names, and binary files all work.
- Output contains no raw secret value.

---

## Task 3: `akv mcp` server
Branch: `feat/mcp-server`
Files:
- `crates/akv-cli/src/mcp.rs` (new)
- `crates/akv-cli/src/main.rs`
- `crates/akv-cli/Cargo.toml` (add `serde_json.workspace = true`)
- `README.md`

1. Add CLI subcommand `akv mcp` (stdio transport).
2. JSON-RPC 2.0, one message per line on stdin/stdout. Nothing else may be written to stdout.
3. Handle:
   - `initialize`: return `{ "protocolVersion": "<client or 2024-11-05>", "capabilities": { "tools": {} }, "serverInfo": { "name": "akv", "version": env!("CARGO_PKG_VERSION") } }`.
   - `notifications/initialized`: no reply.
   - `ping`: return `{}`.
   - `tools/list`: return the single `scan` tool schema with optional `path` string argument (default `.`).
   - `tools/call`: return `{ "content": [{ "type": "text", "text": "<serialized JSON>" }], "isError": false }` on success, or `isError: true` with an error message on tool errors (do not terminate the server).
   - Unknown method: JSON-RPC error `-32601`. Bad JSON: JSON-RPC error `-32700`.
4. Path containment for `scan`:
   - Canonicalize both the server's working directory and the requested `path` with `std::fs::canonicalize`.
   - If `path` does not exist or its canonical path does not start with the canonical working directory, return a tool error (`isError: true`).
5. Result struct:
   - Build a dedicated output struct containing ONLY: relative file path, line, key name, rule id, severity.
   - Do not serialize `Finding` (it contains `fingerprint`), and do not include `masked_preview`.

Tests:
- Drive the handler with in-memory `Read`/`Write` buffers.
- Verify every method, unknown method (`-32601`), bad JSON (`-32700`), path escape (`..` and symlink pointing outside cwd), non-existent path, and that neither the raw secret nor its fingerprint appears in output.

Done when: tests pass and a real MCP client lists and calls the tool (human check).

---

## Task 4: agent hook that blocks reading secret files
Branch: `feat/agent-hook`
Files:
- `crates/akv-cli/src/hook.rs` (new)
- `crates/akv-cli/src/main.rs`
- `README.md`

1. Add CLI subcommand `akv hook pre-tool-use`: read JSON from stdin (`tool_name` and `tool_input`).
2. Inspect tool calls:
   - File tools (`Read`, `Edit`, `Write` -> `tool_input.file_path`; `Grep`, `Glob` -> `tool_input.path`): block if `classify_file` says the target is an env or private key file. Allow `.env.example`.
   - Shell tool (`Bash` -> `tool_input.command`): block obvious references to secret files (e.g., `.env`, `.env.local`, `.env.bak`, `id_rsa`, `id_ed25519`, `.pem`), while allowing safe references like `.env.example`.
3. Blocking behavior:
   - To block: print a short `akv hook: <reason>` message to stderr and exit `2`.
   - Otherwise: exit `0`.
   - Unreadable or malformed JSON input: print `akv hook: invalid input` to stderr and exit `2`.
4. README: add the Claude Code `settings.json` hook snippet and state clearly that this is best-effort and a shell command can bypass it. Do not edit user settings automatically.

Tests:
- `.env`, `.env.local`, `.env.bak`, `id_rsa` blocked.
- `.env.example` and normal source files allowed.
- `cat .env` blocked; `cat .env.example` allowed.
- Malformed stdin exits `2` with stderr reason.
- If `classify_file` does not cover a case, handle it in `hook.rs`.

---

## Task 5: easier installs
Branch: `build/distribution`

Facts:
- Release assets are `akv-v<version>-<target>.tar.gz` (`.zip` on Windows), with the `akv` binary at the archive root.
- Crates are not published to crates.io (`publish = false`). Linux builds are `x86_64` only.

1. In `crates/akv-cli/Cargo.toml`:
   - Ensure `repository = "https://github.com/Authkestra/vault"` is set.
   - Add `[package.metadata.binstall]` using `{ bin }` (NOT `{ name }`, since the crate is `akv-cli` while the binary/archive prefix is `akv`):
     - `pkg-url = "{ repo }/releases/download/v{ version }/{ bin }-v{ version }-{ target }{ archive-suffix }"`
     - `bin-dir = "{ bin }{ binary-ext }"`
     - `pkg-fmt = "tgz"`
     - `[package.metadata.binstall.overrides.'cfg(target_os = "windows")']` with `pkg-fmt = "zip"`
2. Document `cargo binstall --git https://github.com/Authkestra/vault akv-cli` in `README.md`.
3. HUMAN first: create `Authkestra/homebrew-tap` and `Authkestra/scoop-bucket`.
4. Write `packaging/homebrew/akv.rb` and `packaging/scoop/akv.json` in this repo (ready to copy into the tap/bucket repos) using the real sha256 values from the release's `SHA256SUMS.txt`. Never invent a checksum.
5. Skip `npx` for now (needs npm packaging to maintain).

Done when: a human has installed with each method on a clean machine and `akv --version` works.
