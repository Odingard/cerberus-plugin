#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
if (pkg.dependencies['@cerberus-ai/core'] !== '4.0.0') {
  throw new Error(`committed @cerberus-ai/core must be 4.0.0, got ${pkg.dependencies['@cerberus-ai/core']}`);
}
if (JSON.stringify(pkg).includes('file:')) {
  throw new Error('package.json contains a local file: dependency');
}

const dir = mkdtempSync(join(tmpdir(), 'cerberus-pack-'));
try {
  const packed = execFileSync('npm', ['pack', '--json'], { cwd: root, encoding: 'utf8' });
  const [{ filename, files }] = JSON.parse(packed);
  const names = files.map((f) => f.path);
  const required = ['package.json', 'README.md', 'dist/cli.js', 'cerberus.mcp.yml.example'];
  for (const path of required) {
    if (!names.includes(path)) throw new Error(`packed tarball missing ${path}`);
  }
  execFileSync('tar', ['-xzf', filename, '-C', dir], { cwd: root });
  const packedPkg = JSON.parse(readFileSync(join(dir, 'package', 'package.json'), 'utf8'));
  if (packedPkg.dependencies['@cerberus-ai/core'] !== '4.0.0') {
    throw new Error('packed package.json does not pin @cerberus-ai/core 4.0.0');
  }
  if (packedPkg.mcpName !== 'io.github.andrebyrd-odingard/cerberus') {
    throw new Error('packed package.json mcpName must match the existing registry listing');
  }
  if (JSON.stringify(packedPkg).includes('file:')) {
    throw new Error('packed package.json contains a local file: dependency');
  }
  const cli = readFileSync(join(dir, 'package', 'dist', 'cli.js'), 'utf8');
  if (!cli.startsWith('#!/usr/bin/env node')) {
    throw new Error('packed dist/cli.js is missing the node shebang');
  }
  rmSync(join(root, filename), { force: true });
  process.stdout.write(`pack ok: ${filename} (${names.length} files)\n`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
