import fs from 'node:fs';
import path from 'node:path';

const cargoTomlPath = path.resolve(process.cwd(), '../Cargo.toml');
const cargoToml = fs.readFileSync(cargoTomlPath, 'utf8');
const match = cargoToml.match(/\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);

if (!match) {
  throw new Error('Could not read [workspace.package] version from Cargo.toml');
}

export const AKV_VERSION = match[1];
export const AKV_TAG = `v${AKV_VERSION}`;
export const AKV_VERSION_REGEX = AKV_VERSION.replace(/\./g, '\\.');
