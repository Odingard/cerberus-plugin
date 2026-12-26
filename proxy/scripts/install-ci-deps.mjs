#!/usr/bin/env node
/**
 * Install proxy dependencies for CI/release without committing a local
 * file: dependency. @cerberus-ai/core 3.2.0 is not on npm yet, so this
 * temporarily points that dependency at a local core checkout, installs,
 * then restores the committed package.json pin.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const coreDir = resolve(process.env.CERBERUS_CORE_DIR ?? '/tmp/cerberus-core');
const pkgPath = resolve('package.json');
const original = readFileSync(pkgPath, 'utf8');
const pkg = JSON.parse(original);

if (pkg.dependencies?.['@cerberus-ai/core'] !== '3.2.0') {
  throw new Error(
    `committed @cerberus-ai/core must stay 3.2.0, got ${pkg.dependencies?.['@cerberus-ai/core']}`,
  );
}

pkg.dependencies['@cerberus-ai/core'] = `file:${coreDir}`;
writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n');
try {
  execFileSync('npm', ['install', '--no-package-lock'], { stdio: 'inherit' });
} finally {
  writeFileSync(pkgPath, original);
}

const restored = JSON.parse(readFileSync(pkgPath, 'utf8'));
if (restored.dependencies['@cerberus-ai/core'] !== '3.2.0') {
  throw new Error('failed to restore committed @cerberus-ai/core 3.2.0 pin');
}
if (JSON.stringify(restored).includes('file:')) {
  throw new Error('package.json still contains a local file: dependency after restore');
}
