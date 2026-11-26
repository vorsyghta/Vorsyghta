#!/usr/bin/env node
// Build-time gate: refuse to build if a known loader IOC is present.
//
// Runs before `next dev` / `next build` / `next start` so a re-infection
// cannot silently enter the build chain. Exit 1 with the offending path.
//
// IOCs are those confirmed recovered from incident-20260827 and the
// 2026-11-26 re-infection (see security-audit/REINFECTION-2026-11-26.md).

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(new URL('..', import.meta.url).pathname);

// Files that are legitimate to contain these strings: the gate itself, and
// the incident write-up. Everything else is a hit.
const ALLOW = new Set([
  join(ROOT, 'scripts/verify-no-loader.js'),
]);

const MARKERS = [
  'A10-*',
  'q4FZkxX',
  '.npm-ws',
  'npm-ws',
  '95.135.181.84',
  '23.27.13.135',
  '166.88.73.46',
  '194.11.226.41',
  '150.251.113.223',
  'eth_blockNumber',
  'runtimedev-link',
];

// Extensionless bootstrap path used by the historic drop. An untracked
// `frontend/init` with no extension is not something this project ships.
const SUSPECT_PATHS = [
  join(ROOT, 'init'),
  join(ROOT, 'src/init'),
  join(ROOT, '.npmrc.local'),
  join(ROOT, 'api.js'),
];

const EXTS = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.json'];

let failures = 0;

function report(path, detail) {
  failures += 1;
  process.stderr.write(
    `verify-no-loader: BLOCKED — ${detail}\n  ${path}\n` +
    '  This matches a confirmed malware IOC. Remove the payload, not this file.\n'
  );
}

for (const p of SUSPECT_PATHS) {
  if (existsSync(p)) {
    report(p, 'suspicious bootstrap path exists (historic malware drop location)');
  }
}

// Marker scan over JS/MJS/CJS files in frontend/, skipping node_modules,
// .next, and the allowlist.
const { readdirSync, statSync } = await import('node:fs');

function* walk(dir) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '.next' || e.name === '.git') continue;
      yield* walk(full);
    } else if (EXTS.some((x) => e.name.endsWith(x))) {
      yield full;
    }
  }
}

for (const file of walk(ROOT)) {
  if (ALLOW.has(file)) continue;
  let text;
  try {
    if (statSync(file).size > 5 * 1024 * 1024) continue;
    text = readFileSync(file, 'utf8');
  } catch { continue; }
  for (const m of MARKERS) {
    if (text.includes(m)) {
      report(file, `contains IOC marker "${m}"`);
      break;
    }
  }
}

if (failures > 0) {
  process.stderr.write(
    `\nverify-no-loader: ${failures} load-bearing failure(s). Exiting non-zero.\n`
  );
  process.exit(1);
}

process.stdout.write('verify-no-loader: no loader IOCs found.\n');