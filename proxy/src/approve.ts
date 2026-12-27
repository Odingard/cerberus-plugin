/**
 * One-time owner approval for an MCP catalog.
 *
 * This process is started by the owner, not by the agent. It shows the
 * pending fingerprints and suggested capabilities, then signs them with
 * the owner private key. The MCP proxy never loads that key.
 */

import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { createOwnerSigner, ensureOwnerKeypair } from './owner-keys.js';
import {
  approvalPayload,
  loadPendingCatalog,
  saveSignedCatalog,
  type CatalogApprovalPayload,
  type PendingCatalog,
  type SignedCatalogApproval,
} from './catalog-store.js';
import { log } from './log.js';

export function renderApprovalSummary(pending: PendingCatalog): string {
  const lines = [
    `Connection: ${pending.connectionId}`,
    `Server: ${pending.serverName} ${pending.serverVersion}`,
    'Tools and suggested capabilities:',
  ];
  for (const [name, hash] of Object.entries(pending.tools)) {
    const previous = pending.previousTools?.[name];
    const change = !previous ? 'new' : previous !== hash ? 'changed' : 'unchanged';
    lines.push(`  - ${name} [${change}] ${pending.suggestedCapabilities[name] ?? 'unclassified'} ${hash}`);
  }
  if (pending.changes.length > 0) {
    lines.push('Changes:');
    for (const change of pending.changes) lines.push(`  - ${change}`);
  }
  return lines.join('\n');
}

export function signPendingCatalog(
  pending: PendingCatalog,
  capabilities: Record<string, PendingCatalog['suggestedCapabilities'][string]> = pending.suggestedCapabilities,
  authorizedDestinations: string[] = [],
): SignedCatalogApproval {
  ensureOwnerKeypair();
  const signer = createOwnerSigner();
  const payload: CatalogApprovalPayload = {
    connectionId: pending.connectionId,
    serverName: pending.serverName,
    serverVersion: pending.serverVersion,
    tools: pending.tools,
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
  const port = 4310 + Math.floor(Math.random() * 200);
  const consoleUrl = process.env.CERBERUS_CONSOLE_URL;
  if (consoleUrl) {
    log(`Open the signed-in Cerberus console to review this catalog: ${consoleUrl}`);
    log('This public proxy cannot complete a hosted console signature. Use the local approval page below.');
  }

  await new Promise<void>((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
      if (req.method === 'GET' && url.searchParams.get('token') === token) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(approvalPage(pending, token));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/approve') {
        let body = '';
        req.on('data', (chunk) => {
          body += chunk;
        });
        req.on('end', () => {
          const params = new URLSearchParams(body);
          if (params.get('token') !== token || params.get('confirm') !== 'APPROVE') {
            res.writeHead(403, { 'content-type': 'text/plain' });
            res.end('Approval refused.');
            return;
          }
          saveSignedCatalog(signPendingCatalog(pending));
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
      log(`Owner approval page: http://127.0.0.1:${port}/?token=${token}`);
      log(renderApprovalSummary(pending));
    });
    server.on('error', reject);
  });
  log('Owner signed the catalog approval.');
  return 0;
}

function approvalPage(pending: PendingCatalog, token: string): string {
  const summary = renderApprovalSummary(pending)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
  return `<!doctype html>
<html><body>
<h1>Cerberus catalog approval</h1>
<pre>${summary}</pre>
<form method="post" action="/approve">
<input type="hidden" name="token" value="${token}">
<label>Type APPROVE to confirm <input name="confirm"></label>
<button type="submit">Sign approval</button>
</form>
</body></html>`;
}

function readLine(): Promise<string> {
  return new Promise((resolve) => {
    process.stdin.resume();
    process.stdin.once('data', (chunk) => resolve(String(chunk)));
  });
}
