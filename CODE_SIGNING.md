# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

Once production signing is active, Windows will display **SignPath Foundation** as the verified publisher for signed `Authkestra/vault` (`akv`) releases. This document describes the signing status, artifact scope, build pipeline, team roles, privacy behavior, and reporting process.

## Current Status

The application to the SignPath Foundation open-source program is currently in progress.

- Manual `workflow_dispatch` dry runs in GitHub Actions can run against a self-signed `test-signing` policy to validate the CI pipeline end to end.
- Public Windows releases remain unsigned until SignPath Foundation approves the project and enables the `release-signing` certificate.

## Scope

When production signing is enabled, SignPath signs the following Windows `x86_64` release artifacts:

- Tauri MSI installer: `akv_<version>_x64_en-US.msi`
- Tauri NSIS setup executable: `akv_<version>_x64-setup.exe`
- Standalone CLI binary: `akv.exe`, packaged inside `akv-<tag>-x86_64-pc-windows-msvc.zip`

The following are excluded from SignPath signing:

- Binaries compiled locally on developer workstations are never signed.
- Upstream or third-party dependencies are not signed under the SignPath Foundation certificate.
- Linux (`.deb`, `.rpm`, `.AppImage`, `.tar.gz`) and macOS (`.dmg`, `.tar.gz`) release files are not covered by SignPath Windows signing. Verify those files with `SHA256SUMS.txt` and GitHub build provenance attestations.

## Build Pipeline and Provenance

Windows release artifacts are built on GitHub-hosted runners (`windows-latest`) by [`.github/workflows/release.yml`](.github/workflows/release.yml) from `v*` tags on the `master` branch.

Before applying a signature in its hardware security module (HSM), SignPath verifies the artifact origin directly against the originating GitHub Actions run through the SignPath GitHub App. No exportable private keys or code signing certificates are stored in GitHub Actions secrets or on maintainer machines.

After signing completes, the workflow verifies Authenticode signatures, packages the signed `akv.exe` into the release `.zip`, attaches GitHub build provenance attestations (`actions/attest-build-provenance`), and generates `SHA256SUMS.txt` over the final release assets.

## Team Roles and Account Security

| Role | Responsibilities | Maintainer |
| --- | --- | --- |
| Committers and Reviewers | Author code, review pull requests, merge to `master`, and cut release tags. | [`@marcjazz`](https://github.com/marcjazz) (Marco Kuidja) |
| Signing Approvers | Review build provenance and approve release signing requests in SignPath. | [`@marcjazz`](https://github.com/marcjazz) (Marco Kuidja) |

Changes from external contributors require maintainer review before merging to `master`. Multi-factor authentication (MFA) is enforced on both GitHub and SignPath for all accounts with repository write access or signing approval permissions.

## Privacy and End-User Behavior

`akv` runs locally with no telemetry, no analytics, no auto-updater, and no cloud sync. The desktop frontend is bundled inside the binary under a `default-src 'self'` Content Security Policy and makes no outbound network requests.

Raw secret values are stored in Windows Credential Manager under the requested service (default `akv`). They are never written to SQLite, logs, error messages, or keyring migration diffs.

Uninstalling the desktop application uses the standard Windows MSI or NSIS uninstaller available in **Settings > Apps**. Local metadata is stored at `%LOCALAPPDATA%\authkestra-vault\vault.db` and can be removed directly alongside Credential Manager entries if desired.

## Reporting Issues or Suspected Misuse

If you encounter a file signed with a SignPath Foundation certificate for `akv` that looks altered or does not match an official release on [GitHub Releases](https://github.com/Authkestra/vault/releases):

1. Do not run the file.
2. Compute its SHA-256 hash in PowerShell: `Get-FileHash .\<filename> -Algorithm SHA256`.
3. Report the filename, hash, source URL, and details through [GitHub Security Advisories](https://github.com/Authkestra/vault/security/advisories/new).

If misuse or compromise is confirmed, maintainers will coordinate with SignPath Foundation to investigate and revoke the affected signature or certificate.
