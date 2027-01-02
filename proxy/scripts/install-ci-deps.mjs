#!/usr/bin/env node
/**
 * Install proxy dependencies from the committed package.json pin.
 * @cerberus-ai/core 4.0.0 is published on npm, so this installs that
 * package from the registry and leaves the committed 4.0.0 pin unchanged.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const pkgPath = resolve('package.json');
const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));

if (pkg.dependencies?.['@cerberus-ai/core'] !== '4.0.0') {
  throw new Error(
    `committed @cerberus-ai/core must stay 4.0.0, got ${pkg.dependencies?.['@cerberus-ai/core']}`,
  );
}
if (JSON.stringify(pkg).includes('file:')) {
  throw new Error('package.json contains a local file: dependency');
}

execFileSync('npm', ['install', '--no-package-lock'], { stdio: 'inherit' });

const installed = JSON.parse(
  readFileSync(resolve('node_modules/@cerberus-ai/core/package.json'), 'utf8'),
);
if (installed.version !== '4.0.0') {
  throw new Error(`installed @cerberus-ai/core must be 4.0.0, got ${installed.version}`);
}
