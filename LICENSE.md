# Licensing

Authkestra Vault uses a split Open-Core licensing model so the security scanning engine stays fully open-source and auditable, while the desktop application is protected against competing commercial forks.

| Component | Path | License |
| :--- | :--- | :--- |
| **Core Library** | `crates/authkestra-vault-core/` | `MIT OR Apache-2.0` |
| **Desktop Application** | `apps/desktop/` | `FSL-1.1-MIT` |

## Core Library (`MIT OR Apache-2.0`)
Everything inside `crates/authkestra-vault-core` (scanning engine, detection rules, Git hygiene checks, SQLite metadata store, OS keyring wrapper, and remediation logic) is dual-licensed under the MIT License and the Apache License, Version 2.0, at your option.

- See `crates/authkestra-vault-core/LICENSE-MIT`
- See `crates/authkestra-vault-core/LICENSE-APACHE`

## Desktop Application (`FSL-1.1-MIT`)
Everything inside `apps/desktop` (the Tauri v2 desktop wrapper, IPC layer, and React UI) is licensed under the Functional Source License, Version 1.1, MIT Future License (`FSL-1.1-MIT`).

- You may freely use, inspect, modify, and self-build the desktop app for personal or internal business use.
- You may not redistribute or offer it as a competing commercial product or hosted service.
- Each version automatically converts to the MIT License two years after its release date.
- See `apps/desktop/LICENSE-FSL-1.1-MIT`

## Commercial Licensing
For team deployments, custom policies, or commercial licensing inquiries outside the terms of `FSL-1.1-MIT`, contact Authkestra.
