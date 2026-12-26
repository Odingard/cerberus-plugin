import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.mjs';

const gate = await import(pathToFileURL(join(ROOT, '..', 'scripts', 'proxy-release-gate.mjs')).href);

describe('proxy release gate', () => {
  it('publishes only for the exact mcp-proxy-v tag or manual dispatch', () => {
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'release',
        releaseTag: 'mcp-proxy-v0.1.0',
        version: '0.1.0',
      }),
      true,
    );
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'release',
        releaseTag: 'v0.1.0',
        version: '0.1.0',
      }),
      false,
    );
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'release',
        releaseTag: 'mcp-proxy-v0.1.1',
        version: '0.1.0',
      }),
      false,
    );
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'workflow_dispatch',
        publishInput: 'true',
        version: '0.1.0',
      }),
      true,
    );
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'workflow_dispatch',
        publishInput: 'false',
        version: '0.1.0',
      }),
      false,
    );
    assert.equal(
      gate.shouldPublishProxy({
        eventName: 'push',
        releaseTag: 'mcp-proxy-v0.1.0',
        version: '0.1.0',
      }),
      false,
    );
  });

  it('keeps the registry listing name aligned with the proxy mcpName', () => {
    const server = JSON.parse(readFileSync(join(ROOT, '..', 'server.json'), 'utf8'));
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    assert.equal(server.name, 'io.github.andrebyrd-odingard/cerberus');
    assert.equal(pkg.mcpName, server.name);
  });
});
