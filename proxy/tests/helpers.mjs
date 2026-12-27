import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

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

export function startStdioProxy({ serverArgs = [], policy, callLog, extraEnv = {} } = {}) {
  const args = [CLI];
  if (policy) args.push('--policy', policy);
  args.push('--', process.execPath, STDIO_SERVER, ...serverArgs);
  const limitStore = extraEnv.CERBERUS_LIMIT_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-limits-')), 'limits.json');
  const child = spawn(process.execPath, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      CERBERUS_LIMIT_STORE: limitStore,
      CERBERUS_CATALOG_STORE: extraEnv.CERBERUS_CATALOG_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-catalog-')), 'catalogs.json'),
      CERBERUS_CONNECTION_ID: extraEnv.CERBERUS_CONNECTION_ID ?? 'test-stdio',
      ...(callLog ? { CERBERUS_FIXTURE_CALL_LOG: callLog } : {}),
      ...extraEnv,
    },
  });
  return new StdioClient(child);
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

export async function startHttpProxy({ upstream, policy, listen, extraEnv = {} }) {
  const args = [CLI, '--listen', String(listen), '--upstream', upstream];
  if (policy) args.push('--policy', policy);
  const limitStore = extraEnv.CERBERUS_LIMIT_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-limits-')), 'limits.json');
  const child = spawn(process.execPath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      CERBERUS_LIMIT_STORE: limitStore,
      CERBERUS_CATALOG_STORE: extraEnv.CERBERUS_CATALOG_STORE ?? join(mkdtempSync(join(tmpdir(), 'cerberus-catalog-')), 'catalogs.json'),
      CERBERUS_CONNECTION_ID: extraEnv.CERBERUS_CONNECTION_ID ?? 'test-http',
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
