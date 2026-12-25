# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1](https://github.com/Authkestra/vault/compare/v0.2.0...v0.2.1) - 2026-12-24

### Other

- easier installs (binstall, Homebrew, Scoop) and site 0.2.0 ([#23](https://github.com/Authkestra/vault/pull/23))

## [0.2.0](https://github.com/Authkestra/vault/compare/v0.1.3...v0.2.0) - 2026-12-24

### Added

- *(cli)* add pre-tool-use agent hook ([#21](https://github.com/Authkestra/vault/pull/21))
- *(cli)* add akv mcp server ([#20](https://github.com/Authkestra/vault/pull/20))
- *(cli)* add scan CI mode and no plaintext keyring backups ([#18](https://github.com/Authkestra/vault/pull/18))

### Fixed

- *(core)* launch MCP servers through akv run ([#14](https://github.com/Authkestra/vault/pull/14))
- *(core)* stop writing plaintext backups on keyring migration ([#16](https://github.com/Authkestra/vault/pull/16))

## [0.1.3](https://github.com/Authkestra/vault/compare/v0.1.2...v0.1.3) - 2026-12-23

### Other

- *(license)* relicense repository to Apache-2.0 ([#11](https://github.com/Authkestra/vault/pull/11))

## [0.1.2](https://github.com/Authkestra/vault/compare/v0.1.1...v0.1.2) - 2026-12-22

### Fixed

- *(ci)* trigger release workflow from release-plz, sync Tauri version, and auto-publish ([#9](https://github.com/Authkestra/vault/pull/9))

## [0.1.1](https://github.com/Authkestra/vault/compare/v0.1.0...v0.1.1) - 2026-12-22

### Other

- Feat/akv landing ([#6](https://github.com/Authkestra/vault/pull/6))

## [0.1.0](https://github.com/Authkestra/vault/releases/tag/v0.1.0) - 2026-12-22

### Added

- add akv CLI runner and unify akv service and UI branding

### Fixed

- *(akv-cli)* pin workspace path dependency version for cargo-deny
- address PR review findings across keyring migration, git checks, and akv CLI

### Other

- prepare v0.1.0 release and configure release-plz ([#4](https://github.com/Authkestra/vault/pull/4))
