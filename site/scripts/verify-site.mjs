#!/usr/bin/env node
/**
 * Automated acceptance, SEO, and asset verification for akv.authkestra.com.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SITE_ROOT = path.resolve(__dirname, '..');
const DIST = path.join(SITE_ROOT, 'dist');
const INDEX = path.join(DIST, 'index.html');

let passed = 0;
let failed = 0;

function check(label, fn) {
  try {
    const info = fn();
    passed++;
    console.log(`  PASS  ${label}${info ? ` (${info})` : ''}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${label}: ${err?.message || err}`);
  }
}

if (!fs.existsSync(INDEX)) {
  console.error(`Missing ${INDEX}. Run 'pnpm run build' first.`);
  process.exit(1);
}

const html = fs.readFileSync(INDEX, 'utf8');

console.log('\nVerifying akv.authkestra.com build output...\n');

check('Exactly one <h1>', () => {
  const matches = [...html.matchAll(/<h1\b[^>]*>([\s\S]*?)<\/h1>/gi)];
  if (matches.length !== 1) throw new Error(`Expected 1 <h1>, found ${matches.length}`);
  return matches[0][1].replace(/<[^>]+>/g, '').trim();
});

check('Non-skipping heading hierarchy', () => {
  const headings = [...html.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi)].map((m) => ({
    level: Number(m[1]),
    text: m[2].replace(/<[^>]+>/g, '').trim(),
  }));
  let prev = 1;
  for (const h of headings.slice(1)) {
    if (h.level > prev + 1) {
      throw new Error(`Skipped heading level h${prev} -> h${h.level} ("${h.text}")`);
    }
    prev = h.level;
  }
  return `${headings.length} headings`;
});

check('Canonical URL is https://akv.authkestra.com/', () => {
  const m = html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']/i);
  if (!m) throw new Error('Missing canonical link');
  if (m[1] !== 'https://akv.authkestra.com/') throw new Error(`Got ${m[1]}`);
  return m[1];
});

check('Meta description and OpenGraph/Twitter tags', () => {
  for (const name of ['og:title', 'og:description', 'og:image', 'og:url']) {
    if (!new RegExp(`property=["']${name}["']`, 'i').test(html)) {
      throw new Error(`Missing ${name}`);
    }
  }
  if (!/name=["']description["']/i.test(html)) throw new Error('Missing meta description');
  if (!/name=["']twitter:card["']/i.test(html)) throw new Error('Missing twitter:card');
  return 'ok';
});

check('Valid JSON-LD with SoftwareApplication, Organization, WebSite', () => {
  const match = html.match(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i);
  if (!match) throw new Error('Missing JSON-LD block');
  const parsed = JSON.parse(match[1].trim());
  const types = new Set((parsed['@graph'] || [parsed]).map((n) => n['@type']));
  for (const req of ['SoftwareApplication', 'Organization', 'WebSite']) {
    if (!types.has(req)) throw new Error(`Missing @type ${req}`);
  }
  return [...types].join(', ');
});

check('CNAME equals akv.authkestra.com', () => {
  const p = path.join(DIST, 'CNAME');
  if (!fs.existsSync(p)) throw new Error('Missing dist/CNAME');
  const val = fs.readFileSync(p, 'utf8').trim();
  if (val !== 'akv.authkestra.com') throw new Error(`Got "${val}"`);
  return val;
});

for (const asset of [
  'robots.txt',
  'sitemap.xml',
  'llms.txt',
  'favicon.svg',
  'apple-touch-icon.png',
  'og-card.png',
  'akv-demo.webm',
  'akv-demo-poster.png',
  'akv-chapter-1.png',
  'akv-chapter-2.png',
  'akv-chapter-3.png',
]) {
  check(`Asset dist/${asset} exists and is non-empty`, () => {
    const p = path.join(DIST, asset);
    if (!fs.existsSync(p)) throw new Error('Missing');
    const size = fs.statSync(p).size;
    if (size === 0) throw new Error('Empty file');
    return `${(size / 1024).toFixed(1)} KB`;
  });
}

check('prefers-reduced-motion handling present', () => {
  const cssFiles = fs.existsSync(path.join(DIST, '_astro'))
    ? fs.readdirSync(path.join(DIST, '_astro')).filter((f) => f.endsWith('.css'))
    : [];
  const combinedCss = cssFiles
    .map((f) => fs.readFileSync(path.join(DIST, '_astro', f), 'utf8'))
    .join('\n');
  if (!html.includes('prefers-reduced-motion') && !combinedCss.includes('prefers-reduced-motion')) {
    throw new Error('No prefers-reduced-motion media query found');
  }
  return 'found';
});

check('No template chrome (window-controls or LIVE RECORDING)', () => {
  if (/window-controls/i.test(html)) throw new Error('Found window-controls class');
  if (/LIVE RECORDING/i.test(html)) throw new Error('Found LIVE RECORDING text');
  return 'clean';
});

console.log(`\nSummary: ${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
