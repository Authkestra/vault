import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  generatePackaging,
  parseChecksums,
  renderHomebrewFormula,
  renderScoopManifest,
} from './generate-packaging.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const SAMPLE_VERSION = '0.2.0';
const SAMPLE_CHECKSUMS_TEXT = [
  '1d31a145c5402095439a3754ee3df490704bb93523c75d87b41fab0118ac7adf  akv-v0.2.0-aarch64-apple-darwin.tar.gz',
  'c80fc9aa3e19da7b04e2d7d40d04c1a215824d18ecf08bda02c3cbdd0a96d27c  akv-v0.2.0-x86_64-apple-darwin.tar.gz',
  '6dc84e21e6631c9a01a5dbcf6702a2377bf5efa1a78ded7e5119e65f1004cb65  akv-v0.2.0-x86_64-unknown-linux-gnu.tar.gz',
  '69bb80f1cbe6cb6d65a7c870df7ccd449fcabd6a4e7ddf9464345f8b2b4400ed  akv-v0.2.0-x86_64-pc-windows-msvc.zip',
  '',
].join('\n');

test('renders Homebrew formula and Scoop manifest matching tracked 0.2.0 files byte-for-byte', () => {
  const checksums = parseChecksums(SAMPLE_CHECKSUMS_TEXT);
  const expectedBrew = fs.readFileSync(path.join(REPO_ROOT, 'packaging/homebrew/akv.rb'), 'utf8');
  const expectedScoop = fs.readFileSync(path.join(REPO_ROOT, 'packaging/scoop/akv.json'), 'utf8');

  assert.equal(renderHomebrewFormula(SAMPLE_VERSION, checksums), expectedBrew);
  assert.equal(renderScoopManifest(SAMPLE_VERSION, checksums), expectedScoop);
});

test('throws naming missing asset when any of the 4 archives is absent', () => {
  const allAssets = [
    'akv-v0.2.0-aarch64-apple-darwin.tar.gz',
    'akv-v0.2.0-x86_64-apple-darwin.tar.gz',
    'akv-v0.2.0-x86_64-unknown-linux-gnu.tar.gz',
    'akv-v0.2.0-x86_64-pc-windows-msvc.zip',
  ];

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-pkg-missing-'));
  try {
    for (const missing of allAssets) {
      const filtered = SAMPLE_CHECKSUMS_TEXT.split('\n')
        .filter((line) => !line.includes(missing))
        .join('\n');
      const checksumsPath = path.join(tmpDir, 'SHA256SUMS.txt');
      fs.writeFileSync(checksumsPath, filtered, 'utf8');

      assert.throws(
        () =>
          generatePackaging({
            version: SAMPLE_VERSION,
            checksumsPath,
            homebrewOut: path.join(tmpDir, 'homebrew/akv.rb'),
            scoopOut: path.join(tmpDir, 'scoop/akv.json'),
          }),
        (err) => err instanceof Error && err.message.includes(missing),
        `Expected error mentioning ${missing}`,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('rejects malformed SHA-256 hash and invalid version strings', () => {
  assert.throws(() => parseChecksums('not-a-hash  akv-v0.2.0-x86_64-pc-windows-msvc.zip\n'), /Malformed checksum line/);
  assert.throws(
    () =>
      parseChecksums(
        `${'a'.repeat(64)}  dup.zip\n${'b'.repeat(64)}  dup.zip\n`,
      ),
    /Duplicate checksum entry/,
  );

  const checksums = parseChecksums(SAMPLE_CHECKSUMS_TEXT);
  assert.throws(() => renderHomebrewFormula('v0.2.0', checksums), /Invalid semantic version/);
  assert.throws(() => renderScoopManifest('0.2', checksums), /Invalid semantic version/);

  const badMap = new Map(checksums);
  badMap.set('akv-v0.2.0-x86_64-pc-windows-msvc.zip', 'deadbeef');
  assert.throws(() => renderScoopManifest(SAMPLE_VERSION, badMap), /Invalid SHA-256 hash/);
});

test('CLI writes both generated manifest files into a temp directory', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-pkg-cli-'));
  try {
    const checksumsPath = path.join(tmpDir, 'SHA256SUMS.txt');
    const homebrewOut = path.join(tmpDir, 'out/homebrew/akv.rb');
    const scoopOut = path.join(tmpDir, 'out/scoop/akv.json');
    fs.writeFileSync(checksumsPath, SAMPLE_CHECKSUMS_TEXT, 'utf8');

    execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'scripts/generate-packaging.mjs'),
        '--version',
        SAMPLE_VERSION,
        '--checksums',
        checksumsPath,
        '--homebrew-out',
        homebrewOut,
        '--scoop-out',
        scoopOut,
      ],
      { stdio: 'pipe' },
    );

    const expectedBrew = fs.readFileSync(path.join(REPO_ROOT, 'packaging/homebrew/akv.rb'), 'utf8');
    const expectedScoop = fs.readFileSync(path.join(REPO_ROOT, 'packaging/scoop/akv.json'), 'utf8');
    assert.equal(fs.readFileSync(homebrewOut, 'utf8'), expectedBrew);
    assert.equal(fs.readFileSync(scoopOut, 'utf8'), expectedScoop);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
