#!/usr/bin/env node
/**
 * Decide whether a GitHub event may publish @cerberus-ai/mcp-proxy.
 * Only workflow_dispatch with publish=true, or a published release whose
 * tag is exactly mcp-proxy-v<proxy version>, may publish.
 */
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function proxyVersion(root = repoRoot) {
  const pkg = JSON.parse(readFileSync(resolve(root, 'proxy/package.json'), 'utf8'));
  return pkg.version;
}

export function expectedProxyTag(version) {
  return `mcp-proxy-v${version}`;
}

export function shouldPublishProxy({ eventName, publishInput, releaseTag, version }) {
  if (eventName === 'workflow_dispatch') {
    return publishInput === true || publishInput === 'true';
  }
  if (eventName === 'release') {
    return releaseTag === expectedProxyTag(version);
  }
  return false;
}

const invokedDirectly = process.argv[1] && import.meta.url.endsWith(process.argv[1].replaceAll('\\', '/'));

if (invokedDirectly) {
  const version = proxyVersion();
  const allowed = shouldPublishProxy({
    eventName: process.env.GITHUB_EVENT_NAME ?? '',
    publishInput: process.env.PUBLISH_INPUT ?? '',
    releaseTag: process.env.RELEASE_TAG ?? '',
    version,
  });
  process.stdout.write(
    JSON.stringify({
      version,
      expectedTag: expectedProxyTag(version),
      publish: allowed,
    }) + '\n',
  );
  if (process.env.GITHUB_OUTPUT) {
    const { appendFileSync } = await import('node:fs');
    appendFileSync(process.env.GITHUB_OUTPUT, `publish=${allowed}\n`);
    appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\n`);
    appendFileSync(process.env.GITHUB_OUTPUT, `expected_tag=${expectedProxyTag(version)}\n`);
  }
}
