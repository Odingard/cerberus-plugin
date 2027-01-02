#!/usr/bin/env node
/**
 * Install proxy dependencies from the committed package.json pin.
 * @cerberus-ai/core 4.0.0 is published on npm, so this installs that
 * package from the registry and leaves the committed 4.0.0 pin unchanged.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { resolve, sep } from 'node:path';

const pkgPath = resolve('package.json');
const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
const coreInstall = resolve('node_modules/@cerberus-ai/core');
const nodeModulesRoot = resolve('node_modules');

if (pkg.dependencies?.['@cerberus-ai/core'] !== '4.0.0') {
  throw new Error(
    `committed @cerberus-ai/core must stay 4.0.0, got ${pkg.dependencies?.['@cerberus-ai/core']}`,
  );
}
if (JSON.stringify(pkg).includes('file:')) {
  throw new Error('package.json contains a local file: dependency');
}

function installedCoreIsLocalLink() {
  if (!existsSync(coreInstall)) {
    return false;
  }
  if (lstatSync(coreInstall).isSymbolicLink()) {
    return true;
  }
  const real = realpathSync(coreInstall);
  return real !== nodeModulesRoot && !real.startsWith(nodeModulesRoot + sep);
}

if (installedCoreIsLocalLink()) {
  rmSync(coreInstall, { recursive: true, force: true });
}

execFileSync('npm', ['install', '--no-package-lock'], { stdio: 'inherit' });

if (!existsSync(coreInstall) || installedCoreIsLocalLink()) {
  throw new Error('installed @cerberus-ai/core must be the npm package, not a local checkout');
}

const installed = JSON.parse(readFileSync(resolve(coreInstall, 'package.json'), 'utf8'));
if (installed.version !== '4.0.0') {
  throw new Error(`installed @cerberus-ai/core must be 4.0.0, got ${installed.version}`);
}
