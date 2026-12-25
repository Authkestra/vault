# SignPath Foundation Application & Gated Windows Code Signing Design

Date: 2026-12-25
Status: Approved

## Intent and Why

`Authkestra/vault` (`akv`) ships unsigned Windows installers (`.msi`, NSIS `-setup.exe`) and a standalone Windows CLI (`akv.exe`). For a local secret manager, unsigned binaries trigger Windows SmartScreen warnings and undercut user trust. This change prepares the repository for the SignPath Foundation open-source code signing program and wires a gated SignPath GitHub Actions integration so dry runs can exercise `test-signing` right away while public `v*` releases continue uninterrupted until approval.

## Goals

1. Publish `CODE_SIGNING.md` at the repository root covering SignPath attribution, current approval status, artifact scope, build provenance, team roles and MFA, privacy and uninstallation behavior, and misuse reporting.
2. Link `CODE_SIGNING.md` from `README.md` and `akv.authkestra.com` (`DownloadSection.astro`, `Footer.astro`, and `llms.txt.ts`).
3. Update `.github/workflows/release.yml` to support single-pass Windows code signing via `signpath/github-action-submit-signing-request@v3`, gated so `workflow_dispatch` dry runs can use `test-signing` immediately while `v*` releases stay unsigned until `SIGNPATH_RELEASE_SIGNING_ENABLED=true`.
4. Ensure attestations (`actions/attest-build-provenance@v4`) and `SHA256SUMS.txt` always run on the final Windows binaries after signing.

## Non-Goals and Anti-Goals

- No macOS Developer ID signing/notarization or Linux package signing in this change.
- No two-pass Windows signing for the inner desktop `.exe` extracted by NSIS (can be revisited later if needed).
- Do not break Linux, macOS, or unsigned Windows `v*` releases before SignPath Foundation approval.
- Do not attest, checksum, or upload unsigned Windows installers when `release-signing` is enabled.
- Do not claim binaries are already signed by SignPath Foundation before approval.

## Constraints

- Sole maintainer, committer, reviewer, and signing approver: `@marcjazz` (Marco Kuidja), with MFA enforced on both GitHub and SignPath.
- Security and misuse reporting channel: GitHub Security Advisories (`https://github.com/Authkestra/vault/security/advisories/new`).
- Never reference `secrets.*` directly inside GitHub Actions `if:` expressions.
- Fail fast on real `v*` releases if `SIGNPATH_RELEASE_SIGNING_ENABLED` is `true` but `SIGNPATH_ORGANIZATION_ID` or `SIGNPATH_API_TOKEN` is missing.

## Approaches Considered

- **Approach A (chosen): Policy docs + gated single-pass SignPath workflow.**
  Adds `CODE_SIGNING.md`, updates README/site links, and stages `.msi`, `*-setup.exe`, and `cli/akv.exe` into a single SignPath request. One signing request and one approval per release; unblocks a live `test-signing` dry run before approval while keeping `v*` releases working.
- **Approach B (rejected): Two-pass SignPath workflow.**
  Signs the desktop `.exe` and `akv.exe` first, then bundles installers, then signs `.msi` and `*-setup.exe`. Signs the inner NSIS `.exe` too, but doubles approvals per release and splits Tauri's build/bundle step on Windows.
- **Approach C (rejected): Policy docs only.**
  Smallest initial diff, but provides no live `test-signing` workflow run to validate configuration or show during application review.

## Workflow Design (Approach A)

Linux and macOS keep their existing `tauri-apps/tauri-action@v1` upload path unchanged.

Windows always runs `tauri-apps/tauri-action@v1` without `releaseId`, so unsigned installers are never uploaded straight to the draft release. After building both the Tauri bundles and `akv.exe`, a bash metadata step evaluates:

- `vars.SIGNPATH_ORGANIZATION_ID` (SignPath organization UUID; required to enable signing)
- `vars.SIGNPATH_PROJECT_SLUG` (defaults to `vault`)
- `vars.SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` (defaults to `windows-release`)
- `vars.SIGNPATH_RELEASE_SIGNING_ENABLED` (must equal `true` to sign real `v*` releases)
- `secrets.SIGNPATH_API_TOKEN` (SignPath API token)

Behavior:

- `v*` release with `SIGNPATH_RELEASE_SIGNING_ENABLED == 'true'`: requires both `SIGNPATH_ORGANIZATION_ID` and `SIGNPATH_API_TOKEN` (exits 1 if missing) and signs with `release-signing`.
- `v*` release without `SIGNPATH_RELEASE_SIGNING_ENABLED == 'true'`: skips SignPath and publishes unsigned Windows artifacts as before.
- `workflow_dispatch` dry run with both `SIGNPATH_ORGANIZATION_ID` and `SIGNPATH_API_TOKEN` set: signs with `test-signing`.
- `workflow_dispatch` dry run without both set: skips SignPath.

When signing is enabled, Windows stages installers (`signpath-unsigned/<basename>`) and `signpath-unsigned/cli/akv.exe`, uploads `signpath-unsigned` via `actions/upload-artifact@v7`, calls `signpath/github-action-submit-signing-request@v3` with `wait-for-completion: true` and `output-artifact-directory: signpath-signed`, verifies Authenticode signatures via `Get-AuthenticodeSignature` (requiring `Status -eq 'Valid'` for `release-signing`, and non-null signer without `NotSigned`/`HashMismatch` for `test-signing`), zips the signed `akv.exe`, collects all final paths, uploads Windows installers to the draft release, and runs build provenance attestation and `SHA256SUMS.txt` generation.

## Reference SignPath Artifact Configuration XML (`windows-release`)

```xml
<artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
  <zip-file>
    <msi-file path="*.msi">
      <authenticode-sign/>
    </msi-file>
    <pe-file path="*-setup.exe">
      <authenticode-sign/>
    </pe-file>
    <pe-file path="cli/akv.exe">
      <authenticode-sign/>
    </pe-file>
  </zip-file>
</artifact-configuration>
```

After the first `test-signing` dry run, inspect the artifact tree in SignPath to decide whether to add nested `<pe-file>` deep-signing inside `<msi-file>`.

## Verification Criteria

- `.github/workflows/release.yml` parses cleanly as YAML and has no `secrets.` references inside `if:` conditions.
- `pnpm --dir site run build && node site/scripts/verify-site.mjs` exits 0 with `0 failed`.
- `git diff --check` reports no whitespace errors.
