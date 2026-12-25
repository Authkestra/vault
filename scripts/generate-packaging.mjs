#!/usr/bin/env node
/**
 * Generate Homebrew formula and Scoop manifest from a release SHA256SUMS.txt.
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const REPO_URL = 'https://github.com/Authkestra/vault';
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-fA-F]{64}$/;

function validateVersion(version) {
  if (typeof version !== 'string' || !SEMVER_RE.test(version)) {
    throw new Error(`Invalid semantic version: "${version}"`);
  }
}

function assetNames(version) {
  const tag = `v${version}`;
  return {
    macosArm64: `akv-${tag}-aarch64-apple-darwin.tar.gz`,
    macosX64: `akv-${tag}-x86_64-apple-darwin.tar.gz`,
    linuxX64: `akv-${tag}-x86_64-unknown-linux-gnu.tar.gz`,
    windowsX64: `akv-${tag}-x86_64-pc-windows-msvc.zip`,
  };
}

function requireChecksum(checksums, filename) {
  const hash = checksums.get(filename);
  if (!hash) {
    throw new Error(`Missing checksum for required release asset: ${filename}`);
  }
  if (!SHA256_RE.test(hash)) {
    throw new Error(`Invalid SHA-256 hash for ${filename}: "${hash}"`);
  }
  return hash.toLowerCase();
}

export function parseChecksums(content) {
  const map = new Map();
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!match) {
      throw new Error(`Malformed checksum line ${i + 1}: "${line}"`);
    }
    const [, hash, filename] = match;
    if (map.has(filename)) {
      throw new Error(`Duplicate checksum entry for asset: ${filename}`);
    }
    map.set(filename, hash.toLowerCase());
  }
  return map;
}

export function renderHomebrewFormula(version, checksums) {
  validateVersion(version);
  const tag = `v${version}`;
  const assets = assetNames(version);
  const macosArm64Hash = requireChecksum(checksums, assets.macosArm64);
  const macosX64Hash = requireChecksum(checksums, assets.macosX64);
  const linuxX64Hash = requireChecksum(checksums, assets.linuxX64);

  return `class Akv < Formula
  desc "Local-first secret scanner, OS keyring manager, and in-memory env runner"
  homepage "${REPO_URL}"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "${REPO_URL}/releases/download/${tag}/${assets.macosArm64}"
      sha256 "${macosArm64Hash}"
    else
      url "${REPO_URL}/releases/download/${tag}/${assets.macosX64}"
      sha256 "${macosX64Hash}"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "${REPO_URL}/releases/download/${tag}/${assets.linuxX64}"
      sha256 "${linuxX64Hash}"
    end
  end

  def install
    bin.install "akv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/akv --version")
  end
end
`;
}

export function renderScoopManifest(version, checksums) {
  validateVersion(version);
  const tag = `v${version}`;
  const assets = assetNames(version);
  const windowsX64Hash = requireChecksum(checksums, assets.windowsX64);

  const manifest = {
    version,
    description: 'Local-first secret scanner, OS keyring manager, and in-memory env runner',
    homepage: REPO_URL,
    license: 'Apache-2.0',
    architecture: {
      '64bit': {
        url: `${REPO_URL}/releases/download/${tag}/${assets.windowsX64}`,
        hash: windowsX64Hash,
      },
    },
    bin: 'akv.exe',
    checkver: {
      github: REPO_URL,
    },
    autoupdate: {
      architecture: {
        '64bit': {
          url: `${REPO_URL}/releases/download/v$version/akv-v$version-x86_64-pc-windows-msvc.zip`,
          hash: {
            url: `${REPO_URL}/releases/download/v$version/SHA256SUMS.txt`,
            regex: '$sha256\\s+akv-v$version-x86_64-pc-windows-msvc.zip',
          },
        },
      },
    },
  };

  return `${JSON.stringify(manifest, null, 4)}\n`;
}

export function generatePackaging({ version, checksumsPath, homebrewOut, scoopOut }) {
  validateVersion(version);
  const content = fs.readFileSync(checksumsPath, 'utf8');
  const checksums = parseChecksums(content);

  // Validate all four required assets before writing either output.
  const assets = assetNames(version);
  for (const filename of Object.values(assets)) {
    requireChecksum(checksums, filename);
  }

  const formula = renderHomebrewFormula(version, checksums);
  const manifest = renderScoopManifest(version, checksums);

  fs.mkdirSync(path.dirname(homebrewOut), { recursive: true });
  fs.writeFileSync(homebrewOut, formula, 'utf8');

  fs.mkdirSync(path.dirname(scoopOut), { recursive: true });
  fs.writeFileSync(scoopOut, manifest, 'utf8');
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    switch (flag) {
      case '--version':
        args.version = value;
        i++;
        break;
      case '--checksums':
        args.checksumsPath = value;
        i++;
        break;
      case '--homebrew-out':
        args.homebrewOut = value;
        i++;
        break;
      case '--scoop-out':
        args.scoopOut = value;
        i++;
        break;
      default:
        throw new Error(`Unknown argument: ${flag}`);
    }
  }
  for (const key of ['version', 'checksumsPath', 'homebrewOut', 'scoopOut']) {
    if (!args[key]) {
      throw new Error(
        'Usage: generate-packaging.mjs --version <semver> --checksums <path> --homebrew-out <path> --scoop-out <path>',
      );
    }
  }
  return args;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    generatePackaging(opts);
  } catch (err) {
    console.error(`generate-packaging: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
