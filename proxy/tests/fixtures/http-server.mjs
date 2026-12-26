#!/usr/bin/env node
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createState, handleRpc } from './mcp-tools.mjs';

const poisoned = process.argv.includes('--poisoned');
const sseOnly = process.argv.includes('--sse');
const port = Number(process.env.PORT ?? 0);
const callLog = process.env.CERBERUS_FIXTURE_CALL_LOG;
const sessions = new Map();

function persist(state) {
  if (callLog) writeFileSync(callLog, JSON.stringify(state.calls));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');

  if (sseOnly) {
    if (req.method === 'GET' && (url.pathname === '/sse' || url.pathname === '/')) {
      const sessionId = randomUUID();
      const state = createState();
      sessions.set(sessionId, { state, res });
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      res.write(`event: endpoint\ndata: /message?sessionId=${sessionId}\n\n`);
      req.on('close', () => sessions.delete(sessionId));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/message') {
      const sessionId = url.searchParams.get('sessionId');
      const session = sessions.get(sessionId);
      const body = JSON.parse(await readBody(req));
      const reply = handleRpc(body, session.state, { poisoned });
      persist(session.state);
      res.writeHead(202);
      res.end();
      if (reply) session.res.write(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
      return;
    }
    res.writeHead(404);
    res.end();
    return;
  }

  if (req.method === 'POST' && (url.pathname === '/mcp' || url.pathname === '/')) {
    const body = JSON.parse(await readBody(req));
    let sessionId = req.headers['mcp-session-id'];
    if (!sessionId || !sessions.has(sessionId)) {
      sessionId = randomUUID();
      sessions.set(sessionId, { state: createState() });
    }
    const session = sessions.get(sessionId);
    const items = Array.isArray(body) ? body : [body];
    const replies = [];
    for (const item of items) {
      const reply = handleRpc(item, session.state, { poisoned });
      if (reply) replies.push(reply);
    }
    persist(session.state);
    if (replies.length === 0) {
      res.writeHead(202, { 'mcp-session-id': sessionId });
      res.end();
      return;
    }
    const payload = Array.isArray(body) ? replies : replies[0];
    const useSse = String(req.headers['x-fixture-sse'] ?? '') === '1';
    if (useSse) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': sessionId });
      res.end(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': sessionId });
    res.end(JSON.stringify(payload));
    return;
  }

  if (req.method === 'GET') {
    res.writeHead(405);
    res.end();
    return;
  }

  res.writeHead(404);
  res.end();
});

server.listen(port, '127.0.0.1', () => {
  const addr = server.address();
  process.stdout.write(`listening ${addr.port}\n`);
});
