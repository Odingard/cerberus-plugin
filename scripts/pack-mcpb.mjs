#!/usr/bin/env node
/**
 * Build cerberus-mcp-<version>.mcpb from the bundled plugin server.
 * Does not publish.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const PACK_MTIME = new Date('2020-01-01T00:00:00Z');

function stampTree(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) stampTree(path);
    utimesSync(path, PACK_MTIME, PACK_MTIME);
  }
  utimesSync(dir, PACK_MTIME, PACK_MTIME);
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const plugin = JSON.parse(readFileSync(join(root, 'plugin.json'), 'utf8'));
const version = plugin.version;
const staging = join(root, '.mcpb-staging');
const outName = `cerberus-mcp-${version}.mcpb`;
const outPath = join(root, outName);

rmSync(staging, { recursive: true, force: true });
mkdirSync(join(staging, 'server'), { recursive: true });
cpSync(join(root, 'server', 'cerberus-mcp.bundle.mjs'), join(staging, 'server', 'cerberus-mcp.bundle.mjs'));
writeFileSync(
  join(staging, 'manifest.json'),
  JSON.stringify(
    {
      manifest_version: '0.2',
      name: 'cerberus',
      version,
      description: plugin.description,
      author: plugin.author,
      license: 'MIT',
      server: {
        type: 'node',
        entry_point: 'server/cerberus-mcp.bundle.mjs',
        mcp_config: {
          command: 'node',
          args: ['${__dirname}/server/cerberus-mcp.bundle.mjs'],
        },
      },
    },
    null,
    2,
  ) + '\n',
);

rmSync(outPath, { force: true });
stampTree(staging);
execFileSync('zip', ['-X', '-r', '-q', outPath, '.'], {
  cwd: staging,
  env: { ...process.env, TZ: 'UTC' },
});
const sha = createHash('sha256').update(readFileSync(outPath)).digest('hex');
rmSync(staging, { recursive: true, force: true });
process.stdout.write(JSON.stringify({ file: outName, sha256: sha, version }) + '\n');
