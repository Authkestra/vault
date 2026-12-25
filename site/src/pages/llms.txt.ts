import type { APIRoute } from 'astro';
import { AKV_TAG } from '../lib/version';

const LLMS_TXT = `# akv (Authkestra Vault) ${AKV_TAG}

> Local-first secret scanner, OS keyring vault manager, and in-memory env runner.

- Website: https://akv.authkestra.com/
- Repository: https://github.com/Authkestra/vault
- Releases: https://github.com/Authkestra/vault/releases
- Authkestra Org: https://authkestra.com/
- License: Apache-2.0 (https://github.com/Authkestra/vault/blob/master/LICENSE)
- Code Signing Policy: https://github.com/Authkestra/vault/blob/master/CODE_SIGNING.md

## Components

- \`crates/authkestra-vault-core\`: Scans \`.env\`, \`.mcp.json\`, \`claude_desktop_config.json\`, \`.claude/settings.json\`, AWS credentials, SSH private keys, and structured configs. Skips dependency/build/cache directories, binary files, and files over 1 MiB.
- \`apps/desktop\`: Tauri v2 desktop app backed by Secret Service (Linux), Keychain (macOS), and Credential Manager (Windows).
- \`crates/akv-cli\`: CLI binary (\`scan\`, \`set\`, \`delete\`, \`run\`, \`mcp\`, \`hook pre-tool-use\`) resolving \`keyring://<service>/<account>\` and \`akv://<service>/<account>\` references in memory.

## CLI Quickstart

\`\`\`sh
akv scan ~/projects/my-app
akv set OPENAI_API_KEY
akv delete OPENAI_API_KEY
akv run -- npm run dev
akv run --env-file .env.local -- python app.py
\`\`\`

## Security Invariant

Raw secret values never enter SQLite, logs, error messages, keyring migration diffs, or scan/fix IPC responses (only explicit Vault Add/Rotate actions pass a user-entered secret to the local Rust backend to store in the OS keyring).

- SQLite metadata path: \`<data_local_dir>/authkestra-vault/vault.db\`
- \`findings_state(fingerprint, file_path, snoozed, updated_at)\`
- \`vault_secrets(service, account, description, source_file, updated_at)\`
- Frontend CSP: \`default-src 'self'\`; zero telemetry or cloud sync.
- Releases include \`SHA256SUMS.txt\` and GitHub Build Provenance Attestations.
`;

export const GET: APIRoute = async () => {
  return new Response(LLMS_TXT, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
