/**
 * One-time owner approval for an MCP catalog.
 *
 * This process is started by the owner, not by the agent. It shows the
 * pending catalog, lets the owner confirm capabilities, and accepts either
 * a local signature or an approval signed by an external owner key.
 */

import { createServer, type IncomingMessage } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createOwnerSigner, ensureOwnerKeypair } from './owner-keys.js';
import {
  approvalPayload,
  loadPendingCatalog,
  saveSignedCatalog,
  verifySignedApproval,
  type CatalogApprovalPayload,
  type PendingCatalog,
  type SignedCatalogApproval,
} from './catalog-store.js';
import type { ToolCapabilityClass } from '@cerberus-ai/core';
import { log } from './log.js';

const CAPABILITIES: ToolCapabilityClass[] = [
  'read-private',
  'read-untrusted',
  'write',
  'outbound',
  'execute-code',
  'identity',
  'permission',
  'financial',
  'memory',
  'unclassified',
];

const TOKEN_TTL_MS = 5 * 60 * 1000;

export function stripControlChars(text: string): string {
  return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

function hashesOf(pending: PendingCatalog): Record<string, string> {
  return Object.fromEntries(
    Object.entries(pending.tools).map(([name, tool]) => [name, typeof tool === 'string' ? tool : tool.hash]),
  );
}

export function renderApprovalSummary(pending: PendingCatalog): string {
  const lines = [
    `Connection: ${stripControlChars(pending.connectionId)}`,
    `Server: ${stripControlChars(pending.serverName)} ${stripControlChars(pending.serverVersion)}`,
  ];
  if (pending.previousServerName || pending.previousServerVersion) {
    lines.push(
      `Previous server: ${stripControlChars(pending.previousServerName ?? '')} ${stripControlChars(pending.previousServerVersion ?? '')}`,
    );
  }
  lines.push('Tools:');
  for (const [name, tool] of Object.entries(pending.tools)) {
    const snapshot = typeof tool === 'string' ? { hash: tool } : tool;
    const previous = pending.previousTools?.[name];
    const previousHash = previous && typeof previous !== 'string' ? previous.hash : previous;
    const change = !previousHash ? 'new' : previousHash !== snapshot.hash ? 'changed' : 'unchanged';
    lines.push(`  - ${stripControlChars(name)} [${change}] ${pending.suggestedCapabilities[name] ?? 'unclassified'}`);
    if (snapshot.description) lines.push(`    description: ${stripControlChars(snapshot.description)}`);
    if (snapshot.parameters) lines.push(`    arguments: ${stripControlChars(JSON.stringify(snapshot.parameters))}`);
    if (previous && typeof previous !== 'string' && previous.description && previous.description !== snapshot.description) {
      lines.push(`    previous description: ${stripControlChars(previous.description)}`);
    }
  }
  if (pending.changes.length > 0) {
    lines.push('Changes:');
    for (const change of pending.changes) lines.push(`  - ${stripControlChars(change)}`);
  }
  return lines.join('\n');
}

export function signPendingCatalog(
  pending: PendingCatalog,
  capabilities: Record<string, ToolCapabilityClass> = pending.suggestedCapabilities,
  authorizedDestinations: string[] = [],
): SignedCatalogApproval {
  ensureOwnerKeypair();
  const signer = createOwnerSigner();
  const payload: CatalogApprovalPayload = {
    connectionId: pending.connectionId,
    serverName: pending.serverName,
    serverVersion: pending.serverVersion,
    tools: hashesOf(pending),
    capabilities,
    authorizedDestinations,
    approvedAt: Date.now(),
    approverId: 'owner',
    approverKind: 'human',
  };
  return {
    ...payload,
    signature: signer.sign(approvalPayload(payload)),
    keyId: signer.keyId,
  };
}

export function importSignedApproval(path: string): void {
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  const verified = verifySignedApproval(parsed);
  if (!verified) {
    throw new Error('Imported approval is missing or not signed by the owner public key.');
  }
  saveSignedCatalog(verified);
}

export async function runInteractiveApproval(): Promise<number> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    log('Interactive approval requires a terminal owned by the human operator.');
    return 2;
  }
  const pending = loadPendingCatalog();
  if (!pending) {
    log('No pending catalog is waiting for approval.');
    return 1;
  }
  process.stdout.write(`${renderApprovalSummary(pending)}\nType APPROVE to sign this catalog: `);
  const answer = await readLine();
  if (answer.trim() !== 'APPROVE') {
    log('Catalog was not approved.');
    return 1;
  }
  saveSignedCatalog(signPendingCatalog(pending));
  log('Owner signed the catalog approval.');
  return 0;
}

export async function runBrowserApproval(): Promise<number> {
  const pending = loadPendingCatalog();
  if (!pending) {
    log('No pending catalog is waiting for approval.');
    return 1;
  }
  const token = randomBytes(16).toString('hex');
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  let used = false;
  const port = 4310 + Math.floor(Math.random() * 200);
  const expectedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);

  await new Promise<void>((resolve, reject) => {
    const server = createServer((req, res) => {
      if (!hostAllowed(req, expectedHosts)) {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('Host refused.');
        return;
      }
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(approvalPage(pending));
        return;
      }
      if (req.method === 'POST' && req.url === '/approve') {
        if (!originAllowed(req, expectedHosts)) {
          res.writeHead(403, { 'content-type': 'text/plain' });
          res.end('Origin refused.');
          return;
        }
        let body = '';
        req.on('data', (chunk) => {
          body += chunk;
        });
        req.on('end', () => {
          const params = new URLSearchParams(body);
          if (used || Date.now() > expiresAt || !tokenMatches(params.get('code') ?? '', token)) {
            res.writeHead(403, { 'content-type': 'text/plain' });
            res.end('Approval refused.');
            return;
          }
          if (params.get('confirm') !== 'APPROVE') {
            res.writeHead(403, { 'content-type': 'text/plain' });
            res.end('Approval refused.');
            return;
          }
          used = true;
          const capabilities = { ...pending.suggestedCapabilities };
          for (const name of Object.keys(pending.tools)) {
            const chosen = params.get(`capability.${name}`);
            if (chosen && CAPABILITIES.includes(chosen as ToolCapabilityClass)) {
              capabilities[name] = chosen as ToolCapabilityClass;
            }
          }
          saveSignedCatalog(signPendingCatalog(pending, capabilities));
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end('Catalog approved.');
          server.close();
          resolve();
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    server.listen(port, '127.0.0.1', () => {
      log(`Owner approval page: http://127.0.0.1:${port}/`);
      log(`One-time approval code: ${token}`);
      log('This code expires in 5 minutes and can be used once.');
      log(renderApprovalSummary(pending));
    });
    server.on('error', reject);
  });
  log('Owner signed the catalog approval.');
  return 0;
}

function hostAllowed(req: IncomingMessage, expected: Set<string>): boolean {
  const host = String(req.headers.host ?? '');
  return expected.has(host);
}

function originAllowed(req: IncomingMessage, expected: Set<string>): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const url = new URL(origin);
    return expected.has(url.host);
  } catch {
    return false;
  }
}

function tokenMatches(presented: string, expected: string): boolean {
  const left = Buffer.from(presented);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}

function approvalPage(pending: PendingCatalog): string {
  const summary = renderApprovalSummary(pending)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
  const fields = Object.keys(pending.tools)
    .map((name) => {
      const current = pending.suggestedCapabilities[name] ?? 'unclassified';
      const options = CAPABILITIES.map(
        (capability) =>
          `<option value="${capability}"${capability === current ? ' selected' : ''}>${capability}</option>`,
      ).join('');
      return `<label>${escapeHtml(name)} <select name="capability.${escapeHtml(name)}">${options}</select></label>`;
    })
    .join('<br>');
  return `<!doctype html>
<html><body>
<h1>Cerberus catalog approval</h1>
<pre>${summary}</pre>
<form method="post" action="/approve">
${fields}
<label>One-time code <input name="code" autocomplete="off"></label>
<label>Type APPROVE to confirm <input name="confirm"></label>
<button type="submit">Sign approval</button>
</form>
</body></html>`;
}

function escapeHtml(text: string): string {
  return text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
}

function readLine(): Promise<string> {
  return new Promise((resolve) => {
    process.stdin.resume();
    process.stdin.once('data', (chunk) => resolve(String(chunk)));
  });
}
