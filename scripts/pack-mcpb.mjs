#!/usr/bin/env node
/**
 * Build cerberus-mcp-<version>.mcpb from the bundled plugin server.
 * Does not publish.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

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
execFileSync('zip', ['-r', '-q', outPath, '.'], { cwd: staging });
const sha = createHash('sha256').update(readFileSync(outPath)).digest('hex');
rmSync(staging, { recursive: true, force: true });
process.stdout.write(JSON.stringify({ file: outName, sha256: sha, version }) + '\n');
