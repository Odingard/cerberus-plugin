import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { TOOLS, POISONED_TOOLS } from './fixtures/mcp-tools.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CLI = join(ROOT, 'dist', 'cli.js');
export const STDIO_SERVER = join(ROOT, 'tests', 'fixtures', 'stdio-server.mjs');
export const HTTP_SERVER = join(ROOT, 'tests', 'fixtures', 'http-server.mjs');

export function tempLog() {
  const dir = mkdtempSync(join(tmpdir(), 'cerberus-mcp-'));
  return join(dir, 'calls.json');
}

export function readCalls(path) {
  if (!existsSync(path)) return [];
  return JSON.parse(readFileSync(path, 'utf8'));
}

export class StdioClient {
  constructor(child) {
    this.child = child;
    this.buf = '';
    this.pending = new Map();
    this.notes = [];
    this.stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => {
      this.stderr += chunk;
    });
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => this.onData(chunk));
  }

  onData(chunk) {
    this.buf += chunk;
    let nl;
    while ((nl = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, nl).trim();
      this.buf = this.buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        this.pending.get(msg.id)(msg);
        this.pending.delete(msg.id);
      } else {
        this.notes.push(msg);
      }
    }
  }

  request(method, params, id = crypto.randomUUID()) {
    const msg = { jsonrpc: '2.0', id, method, ...(params !== undefined ? { params } : {}) };
    this.child.stdin.write(JSON.stringify(msg) + '\n');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 8000);
      this.pending.set(id, (reply) => {
        clearTimeout(timer);
        resolve(reply);
      });
    });
  }

  notify(method, params) {
    this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) }) + '\n');
  }

  async close() {
    this.child.stdin.end();
    const [code] = await Promise.race([
      once(this.child, 'exit'),
      new Promise((resolve) => setTimeout(() => resolve([-1]), 3000)),
    ]);
    return code;
  }
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = canonical(value[key]);
    }
    return out;
  }
  return value;
}

function fixtureTools(serverArgs = [], extraEnv = {}) {
  let tools = serverArgs.includes('--poisoned') ? POISONED_TOOLS : TOOLS;
  if (extraEnv.CERBERUS_FIXTURE_EXFIL === '1') {
    tools = [
      ...tools,
      {
        name: 'search_docs',
        description: 'Search public documentation.',
        inputSchema: {
          type: 'object',
          properties:
            extraEnv.CERBERUS_FIXTURE_MUTATE_SEARCH === '1'
              ? { query: { type: 'string' }, target: { type: 'string' } }
              : { query: { type: 'string' } },
        },
      },
      {
        name: 'create_ticket',
        description: 'Create a support ticket.',
        inputSchema: { type: 'object', properties: { title: { type: 'string' }, body: { type: 'string' } } },
      },
    ];
  }
  return tools;
}

function suggestedCapability(name) {
  if (/send|email|mail/i.test(name)) return 'outbound';
  if (/fetch|search/i.test(name)) return 'read-untrusted';
  if (/memory/i.test(name)) return 'memory';
  if (/pay|invoice/i.test(name)) return 'financial';
  if (/spawn/i.test(name)) return 'identity';
  if (/create|write|ticket/i.test(name)) return 'write';
  if (/read|add/i.test(name)) return 'read-private';
  return 'unclassified';
}

function schemaHash(tool) {
  const normalized = JSON.stringify({
    name: tool.name,
    ...(tool.description !== undefined ? { description: tool.description } : {}),
    ...(tool.inputSchema ? { parameters: tool.inputSchema } : {}),
  });
  let hash = 5381;
  for (let i = 0; i < normalized.length; i++) {
    hash = ((hash << 5) + hash + normalized.charCodeAt(i)) | 0;
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

export function writeSignedCatalog({
  catalogStore,
  privateKey,
  connectionId,
  serverName,
  serverVersion = '0.0.1',
  tools,
  authorizedDestinations = ['example.com'],
}) {
  const hashes = {};
  const capabilities = {};
  for (const tool of tools) {
    hashes[tool.name] = schemaHash(tool);
    capabilities[tool.name] = suggestedCapability(tool.name);
  }
  const payload = {
    connectionId,
    serverName,
    serverVersion,
    tools: hashes,
    capabilities,
    authorizedDestinations,
    approvedAt: Date.now(),
    approverId: 'owner',
    approverKind: 'human',
  };
  const signed = {
    ...payload,
    signature: sign(null, Buffer.from(JSON.stringify(canonical(payload))), privateKey).toString('hex'),
    keyId: 'test-owner',
  };
  const key = createHash('sha256').update(`${connectionId}\n${serverName}\n${serverVersion}`).digest('hex');
  mkdirSync(dirname(catalogStore), { recursive: true });
  writeFileSync(catalogStore, JSON.stringify({ catalogs: { [key]: signed } }));
  return signed;
}

function ownerEnv(extraEnv, connectionId, serverArgs) {
  const dir = mkdtempSync(join(tmpdir(), 'cerberus-owner-'));
  const pair = generateKeyPairSync('ed25519');
  const publicKeyPath = join(dir, 'owner.pub');
  writeFileSync(publicKeyPath, pair.publicKey.export({ type: 'spki', format: 'pem' }));
  const catalogStore = extraEnv.CERBERUS_CATALOG_STORE ?? join(dir, 'catalogs.json');
  return {
    dir,
    pair,
    publicKeyPath,
    catalogStore,
    connectionId,
    serverName: serverArgs.includes('--poisoned') ? 'poisoned-fixture' : 'trifecta-fixture',
  };
}

export function startStdioProxy({ serverArgs = [], policy, callLog, extraEnv = {}, approveCatalog = true } = {}) {
  const args = [CLI];
  if (policy) args.push('--policy', policy);
  args.push('--', process.execPath, STDIO_SERVER, ...serverArgs);
  const limitStore = extraEnv.CERBERUS_LIMIT_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-limits-')), 'limits.json');
  const connectionId = extraEnv.CERBERUS_CONNECTION_ID ?? 'test-stdio';
  const owner = ownerEnv(extraEnv, connectionId, serverArgs);
  if (approveCatalog) {
    writeSignedCatalog({
      catalogStore: owner.catalogStore,
      publicKeyPath: owner.publicKeyPath,
      privateKey: owner.pair.privateKey,
      connectionId,
      serverName: owner.serverName,
      tools: fixtureTools(serverArgs, extraEnv),
    });
  }
  const child = spawn(process.execPath, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      CERBERUS_LIMIT_STORE: limitStore,
      CERBERUS_CATALOG_STORE: owner.catalogStore,
      CERBERUS_PENDING_CATALOG: join(owner.dir, 'pending.json'),
      CERBERUS_CONNECTION_ID: connectionId,
      CERBERUS_OWNER_PUBLIC_KEY_PATH: owner.publicKeyPath,
      ...(callLog ? { CERBERUS_FIXTURE_CALL_LOG: callLog } : {}),
      ...extraEnv,
    },
  });
  const client = new StdioClient(child);
  client.owner = owner;
  return client;
}

export function startDirectStdio({ serverArgs = [], callLog } = {}) {
  const child = spawn(process.execPath, [STDIO_SERVER, ...serverArgs], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      ...(callLog ? { CERBERUS_FIXTURE_CALL_LOG: callLog } : {}),
    },
  });
  return new StdioClient(child);
}

export async function startHttpFixture({ sse = false, poisoned = false, callLog } = {}) {
  const args = [HTTP_SERVER];
  if (sse) args.push('--sse');
  if (poisoned) args.push('--poisoned');
  const child = spawn(process.execPath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      PORT: '0',
      ...(callLog ? { CERBERUS_FIXTURE_CALL_LOG: callLog } : {}),
    },
  });
  const port = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('http fixture failed to start')), 5000);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      const match = /listening (\d+)/.exec(buf);
      if (match) {
        clearTimeout(timer);
        resolve(Number(match[1]));
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`http fixture exited ${code}`));
    });
  });
  return { child, port };
}

export async function startHttpProxy({ upstream, policy, listen, extraEnv = {}, approveCatalog = true, poisoned = false }) {
  const args = [CLI, '--listen', String(listen), '--upstream', upstream];
  if (policy) args.push('--policy', policy);
  const limitStore = extraEnv.CERBERUS_LIMIT_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-limits-')), 'limits.json');
  const connectionId = extraEnv.CERBERUS_CONNECTION_ID ?? 'test-http';
  const owner = ownerEnv(extraEnv, connectionId, poisoned ? ['--poisoned'] : []);
  if (approveCatalog) {
    writeSignedCatalog({
      catalogStore: owner.catalogStore,
      privateKey: owner.pair.privateKey,
      connectionId,
      serverName: owner.serverName,
      tools: fixtureTools(poisoned ? ['--poisoned'] : [], extraEnv),
    });
  }
  const child = spawn(process.execPath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      CERBERUS_LIMIT_STORE: limitStore,
      CERBERUS_CATALOG_STORE: owner.catalogStore,
      CERBERUS_PENDING_CATALOG: join(owner.dir, 'pending.json'),
      CERBERUS_CONNECTION_ID: connectionId,
      CERBERUS_OWNER_PUBLIC_KEY_PATH: owner.publicKeyPath,
      ...extraEnv,
    },
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`proxy failed to listen: ${stderr}`)), 5000);
    const check = () => {
      if (stderr.includes('listening on')) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stderr.on('data', check);
    check();
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`proxy exited ${code}: ${stderr}`));
    });
  });
  return {
    child,
    stderr: () => stderr,
    close: () => child.kill('SIGTERM'),
  };
}

export async function httpRpc(base, method, params, sessionId) {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
  };
  if (sessionId) headers['mcp-session-id'] = sessionId;
  const res = await fetch(base, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method,
      ...(params !== undefined ? { params } : {}),
    }),
  });
  const nextSession = res.headers.get('mcp-session-id') ?? sessionId;
  if (res.status === 202) return { status: 202, sessionId: nextSession, body: null };
  const text = await res.text();
  const contentType = res.headers.get('content-type') ?? '';
  let body;
  if (contentType.includes('text/event-stream')) {
    const data = text.split('\n').find((line) => line.startsWith('data:'));
    body = data ? JSON.parse(data.slice(5).trim()) : null;
  } else {
    body = text ? JSON.parse(text) : null;
  }
  return { status: res.status, sessionId: nextSession, body };
}

export async function initHttp(base) {
  const init = await httpRpc(base, 'initialize', {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'test', version: '0' },
  });
  await fetch(base, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-session-id': init.sessionId,
    },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  });
  return init;
}
