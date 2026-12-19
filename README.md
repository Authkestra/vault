# Authkestra Vault

Authkestra Vault is a local-first desktop credential finder. It scans only folders
the user enters, streams masked findings to the Tauri UI, and stores finding
metadata (including SHA-256 fingerprints) in a local SQLite database. Secret
values are not included in findings, persisted, or logged.

## Workspace

- `crates/authkestra-vault-core` contains the scanner, credential rules, metadata
  store, and reversible file protections.
- `apps/desktop` is a Tauri v2 shell with a small local frontend.

## Run

Install the native prerequisites for Tauri v2 on your operating system, then:

```sh
cargo test -p authkestra-vault-core
cargo run --manifest-path apps/desktop/Cargo.toml
```

In the app, enter one or more comma-separated scan roots. The scanner includes
hidden config files, honors the selected roots rather than traversing the whole
filesystem, skips common generated directories, and limits individual files to
2 MiB. It recognizes common live-key prefixes, sensitive key assignments, and
plain-text secrets in JSON-style agent configuration files.

The initial protections add `.env` ignore rules to a repository `.gitignore` and
add Claude Code `permissions.deny` rules. Existing files are backed up before
replacement; Claude settings are patched without reserializing unrelated JSON
formatting. Snoozes are stored with finding metadata.

## Local-only behavior

The desktop frontend is bundled locally and makes no network requests. There is
no telemetry or cloud service integration. SQLite stores only paths, line
numbers, key names, rule identifiers, severity, masked previews, fingerprints,
and snooze state.

The initial release does not yet migrate credentials into the OS keyring or
provide an unmasked reveal action. Findings stay masked by default.

## License

Authkestra Vault uses a split Open-Core license: the core library in
`crates/authkestra-vault-core` is dual-licensed under `MIT OR Apache-2.0`, and
the desktop application in `apps/desktop` is licensed under `FSL-1.1-MIT`. See
[`LICENSE.md`](LICENSE.md) for details.
