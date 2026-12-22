# `akv.authkestra.com` Landing Page Design

**Date:** 2026-12-22  
**Branch:** `feat/akv-landing` (branched off `master` at `b9ad11b`)  
**Scope:** Static landing page for `akv` (Authkestra Vault) hosted on GitHub Pages at `https://akv.authkestra.com`

## Intent and primary goal

Give developers visiting `akv.authkestra.com` a clear, verifiable picture of what `akv` does and one obvious primary action: **download the desktop app** (with the `akv` CLI and checksum verification close behind).

`akv` scans local repositories and AI agent configs (`.env`, `.mcp.json`, `claude_desktop_config.json`, `.claude/settings.json`, AWS credentials, SSH private keys) for exposed credentials, moves secrets into the native OS keyring, and resolves `keyring://` / `akv://` references in memory at child-process launch.

## Visual identity

Match the actual `apps/desktop` Tauri application so the website and downloaded binary feel like the same tool:

- Ground `#0e0f12`, surface pane `#14161a`, elevated `#1b1e24`, hairline border `#22252d`, interactive border `#303542`.
- Primary text `#f3f4f6`, body text `#8b92a1`, muted `#646b7a`.
- Emerald accent `#10b981` (`#047857` filled primary button background, hover `#065f46`, with `#ffffff` text for WCAG AA contrast; `#34d399` / `#10b981` for text, focus rings, and active borders).
- Severity hues (red/amber/sky) used only inside scanner and diff previews.
- Self-hosted `Inter Variable` and `JetBrains Mono Variable` via `@fontsource-variable/*`.
- Structural restraint: 1px hairline panes, zero fake macOS window dots, zero pulsing `"LIVE RECORDING"` pills, zero all-caps eyebrow labels, no decorative emojis.

## Architecture and deployment

- **Location:** `site/` inside `Authkestra/vault`, isolated from `apps/desktop` and the Rust workspace.
- **Framework:** Astro static SSG (`astro ^7.0.2`), zero UI framework runtime overhead.
- **Hosting:** GitHub Pages via `.github/workflows/pages.yml`, triggered on `push` to `master` affecting `site/**` or `.github/workflows/pages.yml`, plus `workflow_dispatch`.
- **Custom domain:** `site/public/CNAME` containing `akv.authkestra.com`.
- **Verification:** `site/scripts/verify-site.mjs` runs as part of `pages.yml` after `pnpm run build`.

## Page sections

1. **Navigation (`Nav.astro`):** `akv` diamond keyhole mark, subtle `by Authkestra` link (`https://authkestra.com`), section links (`How it works`, `Security`, `CLI`), GitHub link, and primary `Download` CTA.
2. **Hero + Recorded Walkthrough (`Hero.astro`):**
   - OS-auto-detected Download CTA (defaults to `https://github.com/Authkestra/vault/releases` and progressively enhances via GitHub's `releases/latest` API once `v0.1.0` is published).
   - High-DPI walkthrough recorded directly from the real `apps/desktop` React 19 UI (mocked Tauri IPC with synthetic masked findings), encoded as VP9 WebM (`akv-demo.webm`) with high-DPI PNG poster (`akv-demo-poster.png`) and per-chapter stills (`akv-chapter-1.png` to `akv-chapter-3.png`). Three clickable chapters sync to video playback (or switch stills for `prefers-reduced-motion: reduce`): Scan repos & MCP, Masked diff fix, Vault metadata.
   - Respects `prefers-reduced-motion: reduce` by showing static chapter stills instead of autoplaying video.
3. **Interactive Inspector (`InteractiveInspector.astro`):**
   - WAI-ARIA tabbed preview for `.env`, `.mcp.json`, and `.claude/settings.json`.
   - Toggle button applies or reverts the unified diff (masked plaintext -> `keyring://akv/...` or `permissions.deny` rule) and updates the adjacent SQLite `vault.db` view (`findings_state`, `vault_secrets`) to show no raw secret column exists.
4. **Security Invariant (`SecurityInvariant.astro`):**
   - 2-column hairline ledger covering SQLite metadata tables, native OS keyring backends, zero network footprint (`default-src 'self'`), and attested releases (`actions/attest-build-provenance@v4` + `SHA256SUMS.txt`).
5. **CLI Companion (`CliSection.astro`):**
   - Copyable terminal commands for `akv scan`, `akv set`, `akv delete`, and `akv run -- ...` with `.env` keyring URI references.
6. **Download Matrix (`DownloadSection.astro`):**
   - WAI-ARIA platform tabs (`Linux`, `macOS`, `Windows`, `From source`) auto-selected to the visitor's OS, listing exact release artifacts, `SHA256SUMS.txt` verification commands, and split open-core licensing (`MIT OR Apache-2.0` for core/CLI, `FSL-1.1-MIT` for desktop).
7. **Footer (`Footer.astro`):** Links to `Authkestra/vault`, Releases, `LICENSE.md`, and the Authkestra ecosystem (`authkestra.com`, `docs.authkestra.com`, `play.authkestra.com`).

## Non-goals

- Modifying `apps/desktop` or Rust workspace code.
- Adding telemetry, analytics, or external font/CDN requests.
- Hardcoding specific unpublished release asset URLs that would 404 before `v0.1.0` is tagged.
