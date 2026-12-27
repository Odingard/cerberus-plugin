/**
 * Streamable HTTP MCP proxy, with HTTP+SSE passthrough for older servers.
 *
 * Session state is keyed by Mcp-Session-Id. tools/call is inspected before
 * the upstream hop; other methods are forwarded.
 */

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import {
  extractToolResultText,
  hasRequestId,
  isJsonRpcMessage,
  isNotification,
  isRequest,
  jsonRpcError,
  jsonRpcResult,
  parseToolCallParams,
  type JsonRpcMessage,
} from './jsonrpc.js';
import { SessionInspector, extractToolsFromListResult } from './inspect.js';
import { log } from './log.js';
import type { McpProxyPolicy } from './policy.js';
import { upstreamAuthHeaders } from './credentials.js';

export interface HttpProxyOptions {
  listenHost: string;
  listenPort: number;
  upstream: string;
  policy: McpProxyPolicy;
}

interface SessionState {
  clientId: string;
  upstreamId: string | null;
  inspector: SessionInspector;
  mode: 'streamable' | 'sse' | 'unknown';
  ssePostUrl: string | null;
  sseClients: Set<ServerResponse>;
  sseWaiters: Map<string, { resolve: (msg: unknown) => void; reject: (err: Error) => void }>;
}

interface SseEvent {
  event?: string;
  data: string;
  id?: string;
}

export async function runHttpProxy(options: HttpProxyOptions): Promise<void> {
  const sessions = new Map<string, SessionState>();

  const server = createServer((req, res) => {
    void handleHttp(req, res, options, sessions).catch((err) => {
      const message = err instanceof Error ? err.message : String(err);
      log(`http handler error: ${message}`);
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message } }));
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(options.listenPort, options.listenHost, () => resolve());
    server.on('error', reject);
  });

  log(`listening on http://${options.listenHost}:${options.listenPort} -> ${options.upstream}`);
}

async function handleHttp(
  req: IncomingMessage,
  res: ServerResponse,
  options: HttpProxyOptions,
  sessions: Map<string, SessionState>,
): Promise<void> {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
  const ssePost = url.pathname === '/message' || url.pathname === '/messages';

  if (req.method === 'GET') {
    await handleGet(req, res, options, sessions, url);
    return;
  }

  if (req.method === 'DELETE') {
    const sid = headerSession(req);
    if (sid) {
      const session = sessions.get(sid);
      session?.inspector.destroy();
      sessions.delete(sid);
      if (session?.upstreamId && session.mode === 'streamable') {
        await fetch(options.upstream, {
          method: 'DELETE',
          headers: { 'mcp-session-id': session.upstreamId, ...upstreamAuthHeaders() },
        }).catch(() => undefined);
      }
    }
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method !== 'POST') {
    res.writeHead(405, { allow: 'GET, POST, DELETE' });
    res.end();
    return;
  }

  const body = await readBody(req);
  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
    return;
  }

  const querySid = url.searchParams.get('sessionId') ?? undefined;
  const incomingSid = headerSession(req) ?? querySid;
  const initialize = containsInitialize(parsed);
  let session = incomingSid ? sessions.get(incomingSid) : undefined;

  if (!session && initialize) {
    session = createSession(options);
  }
  if (!session && incomingSid) {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unknown Mcp-Session-Id' }));
    return;
  }
  if (!session) {
    session = createSession(options);
  }
  sessions.set(session.clientId, session);

  if (session.mode === 'unknown') {
    await ensureUpstreamMode(session, options.upstream, parsed);
  } else if (session.mode === 'sse' && !session.ssePostUrl) {
    await openUpstreamSse(session, options.upstream);
  }

  const reply = await dispatchHttpPayload(parsed, session, options);

  if (ssePost || session.mode === 'sse' && ssePost) {
    if (reply !== undefined) {
      for (const client of session.sseClients) {
        client.write(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
      }
    }
    res.writeHead(202, { 'mcp-session-id': session.clientId });
    res.end();
    return;
  }

  const headers: Record<string, string> = {
    'mcp-session-id': session.clientId,
  };

  if (reply === undefined) {
    res.writeHead(202, headers);
    res.end();
    return;
  }

  const accept = String(req.headers.accept ?? '');
  const wantsSse = accept.includes('text/event-stream') && !accept.includes('application/json');
  if (wantsSse) {
    res.writeHead(200, { ...headers, 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    res.write(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
    res.end();
    return;
  }

  res.writeHead(200, { ...headers, 'content-type': 'application/json' });
  res.end(JSON.stringify(reply));
}

async function handleGet(
  req: IncomingMessage,
  res: ServerResponse,
  options: HttpProxyOptions,
  sessions: Map<string, SessionState>,
  url: URL,
): Promise<void> {
  const accept = String(req.headers.accept ?? '');

  const requestedSid = headerSession(req);
  let session = requestedSid ? sessions.get(requestedSid) : undefined;
  if (requestedSid && !session) {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unknown Mcp-Session-Id' }));
    return;
  }
  if (!session && url.pathname !== '/sse') {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Mcp-Session-Id is required' }));
    return;
  }
  if (!session) {
    session = createSession(options);
    sessions.set(session.clientId, session);
  }

  if (url.pathname === '/sse') {
    session.mode = session.mode === 'streamable' ? session.mode : 'sse';
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
      'mcp-session-id': session.clientId,
    });
    session.sseClients.add(res);
    req.on('close', () => session?.sseClients.delete(res));
    try {
      await openUpstreamSse(session, options.upstream, res);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      res.write(`event: error\ndata: ${JSON.stringify({ message })}\n\n`);
    }
    return;
  }

  if (!accept.includes('text/event-stream')) {
    res.writeHead(405);
    res.end();
    return;
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
    'mcp-session-id': session.clientId,
  });

  const upstreamGet = await fetch(options.upstream, {
    method: 'GET',
    headers: {
      accept: 'text/event-stream',
      ...upstreamAuthHeaders(),
      ...(session.upstreamId ? { 'mcp-session-id': session.upstreamId } : {}),
    },
  });
  if (!upstreamGet.ok || !upstreamGet.body) {
    res.writeHead(upstreamGet.status === 405 ? 405 : 502);
    res.end();
    return;
  }
  await pipeSse(upstreamGet.body, res, session);
}

function createSession(options: HttpProxyOptions): SessionState {
  const clientId = randomUUID();
  const session: SessionState = {
    clientId,
    upstreamId: null,
    mode: 'unknown',
    ssePostUrl: null,
    sseClients: new Set(),
    sseWaiters: new Map(),
    inspector: null as unknown as SessionInspector,
  };
  session.inspector = new SessionInspector(
    options.policy,
    async (name, args, forwardParams) => {
      const response = await postUpstream(session, options.upstream, {
        jsonrpc: '2.0',
        id: randomUUID(),
        method: 'tools/call',
        params: forwardParams ?? { name, arguments: args },
      });
      const message = Array.isArray(response.body) ? response.body[0] : response.body;
      if (isJsonRpcMessage(message) && message.error) {
        return { raw: message, text: JSON.stringify(message.error) };
      }
      const result = isJsonRpcMessage(message) ? message.result : message;
      return { raw: result, text: extractToolResultText(result) };
    },
    async (method, params) => {
      const response = await postUpstream(session, options.upstream, {
        jsonrpc: '2.0',
        id: randomUUID(),
        method,
        params,
      });
      const message = Array.isArray(response.body) ? response.body[0] : response.body;
      return isJsonRpcMessage(message) ? message.result : message;
    },
  );
  return session;
}

async function ensureUpstreamMode(
  session: SessionState,
  upstream: string,
  firstPayload: unknown,
): Promise<void> {
  const probePayload = isInitialize(firstPayload)
    ? firstPayload
    : {
        jsonrpc: '2.0',
        id: 'cerberus-mode-probe',
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'cerberus-mcp-proxy', version: '0.2.0' },
        },
      };
  try {
    const probe = await fetch(upstream, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...upstreamAuthHeaders(),
      },
      body: JSON.stringify(probePayload),
    });
    if (probe.status === 404 || probe.status === 405) {
      session.mode = 'sse';
      await openUpstreamSse(session, upstream);
      return;
    }
    session.mode = 'streamable';
    const sessionId = probe.headers.get('mcp-session-id');
    if (sessionId) session.upstreamId = sessionId;
    if (isInitialize(firstPayload)) {
      (session as SessionState & { probeBody?: unknown; probeUsed?: boolean }).probeBody =
        await readResponseBody(probe);
      (session as SessionState & { probeUsed?: boolean }).probeUsed = false;
    } else {
      await readResponseBody(probe);
    }
  } catch {
    session.mode = 'sse';
    await openUpstreamSse(session, upstream);
  }
}

async function dispatchHttpPayload(
  parsed: unknown,
  session: SessionState,
  options: HttpProxyOptions,
): Promise<unknown | undefined> {
  if (Array.isArray(parsed)) {
    const replies: unknown[] = [];
    let sawRequest = false;
    for (const item of parsed) {
      const reply = await dispatchOne(item, session, options);
      if (reply !== undefined) {
        sawRequest = true;
        replies.push(reply);
      }
    }
    return sawRequest ? replies : undefined;
  }
  return dispatchOne(parsed, session, options);
}

async function dispatchOne(
  raw: unknown,
  session: SessionState,
  options: HttpProxyOptions,
): Promise<unknown | undefined> {
  if (!isJsonRpcMessage(raw)) {
    log('rejected non-JSON-RPC HTTP frame');
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const auth = session.inspector.authorizeMethod(raw.method);
  if (raw.method && !auth.allowed) {
    if (!hasRequestId(raw)) return undefined;
    return jsonRpcError(raw.id, -32601, auth.reason ?? 'method blocked by Cerberus');
  }

  if (raw.method === 'tools/call') {
    if (!hasRequestId(raw)) {
      log('rejected uninspected tools/call with missing or null id');
      return undefined;
    }
    const parsed = parseToolCallParams(raw.params);
    if ('error' in parsed) {
      return jsonRpcError(raw.id, -32602, parsed.error);
    }
    const decision = await session.inspector.handleToolCall(
      parsed.name,
      parsed.arguments,
      parsed.forwardParams,
    );
    return jsonRpcResult(raw.id, decision.result);
  }

  if (
    raw.method === 'resources/read' ||
    raw.method === 'resources/subscribe' ||
    raw.method === 'resources/list' ||
    raw.method === 'prompts/get' ||
    raw.method === 'prompts/list' ||
    raw.method === 'completion/complete'
  ) {
    if (!hasRequestId(raw)) {
      log(`rejected uninspected ${raw.method} with missing or null id`);
      return undefined;
    }
    const decision = await session.inspector.handleGuardedMethod(raw.method, raw.params);
    return jsonRpcResult(raw.id, decision.result);
  }

  if (isNotification(raw) || (!isRequest(raw) && raw.method === undefined)) {
    await postUpstream(session, options.upstream, raw);
    return undefined;
  }

  if (!isRequest(raw)) {
    if (isJsonRpcMessage(raw) && raw.id !== undefined && raw.id !== null && raw.method === undefined) {
      const inspected = session.inspector.inspectClientAnswer(raw.result ?? raw.error);
      if (!inspected.allowed) {
        return jsonRpcError(raw.id, -32002, inspected.reason ?? 'client answer blocked');
      }
    }
    await postUpstream(session, options.upstream, raw);
    return undefined;
  }

  const forwarded = await postUpstream(session, options.upstream, raw);
  if (raw.method === 'tools/list') {
    const body = forwarded.body;
    const message = Array.isArray(body)
      ? body.find((item) => isJsonRpcMessage(item) && item.id === raw.id) ?? body[0]
      : body;
    if (isJsonRpcMessage(message) && message.result) {
      await session.inspector.scanAndRememberTools(extractToolsFromListResult(message.result));
    }
  }
  if (raw.method === 'initialize') {
    if (forwarded.sessionId) session.upstreamId = forwarded.sessionId;
    const body = forwarded.body;
    const message = Array.isArray(body)
      ? body.find((item) => isJsonRpcMessage(item) && item.id === raw.id) ?? body[0]
      : body;
    const result = isJsonRpcMessage(message) ? message.result : undefined;
    const verified = session.inspector.observeInitialize(result);
    if (!verified.ok) {
      return jsonRpcError(raw.id, -32001, verified.reason);
    }
  }
  return forwarded.body;
}

async function postUpstream(
  session: SessionState,
  upstream: string,
  body: unknown,
): Promise<{ body: unknown; sessionId: string | null }> {
  const stashed = session as SessionState & { probeBody?: unknown; probeUsed?: boolean };
  if (stashed.probeBody !== undefined && stashed.probeUsed === false && isInitialize(body)) {
    stashed.probeUsed = true;
    return { body: stashed.probeBody, sessionId: session.upstreamId };
  }

  if (session.mode === 'sse') {
    if (!session.ssePostUrl) await openUpstreamSse(session, upstream);
    const postUrl = session.ssePostUrl ?? upstream;
    const id = isJsonRpcMessage(body) ? body.id : undefined;
    const waiter =
      id !== undefined && id !== null
        ? new Promise<unknown>((resolve, reject) => {
            session.sseWaiters.set(String(id), { resolve, reject });
          })
        : null;
    const response = await fetch(postUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...upstreamAuthHeaders() },
      body: JSON.stringify(body),
    });
    if (response.status === 202) {
      if (!waiter) return { body: undefined, sessionId: session.upstreamId };
      const message = await waiter;
      return { body: message, sessionId: session.upstreamId };
    }
    const parsed = await readResponseBody(response);
    return { body: parsed, sessionId: session.upstreamId };
  }

  const response = await fetch(upstream, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...upstreamAuthHeaders(),
      ...(session.upstreamId ? { 'mcp-session-id': session.upstreamId } : {}),
    },
    body: JSON.stringify(body),
  });
  const sessionId = response.headers.get('mcp-session-id');
  if (sessionId) session.upstreamId = sessionId;
  if (response.status === 202) return { body: undefined, sessionId: session.upstreamId };
  const parsed = await readResponseBody(response, isJsonRpcMessage(body) ? body.id : undefined);
  return { body: parsed, sessionId: session.upstreamId };
}

async function readResponseBody(response: Response, matchId?: unknown): Promise<unknown> {
  const contentType = response.headers.get('content-type') ?? '';
  const text = await response.text();
  if (!text) return undefined;
  if (contentType.includes('text/event-stream')) {
    const events = parseSse(text);
    const messages = events
      .filter((event) => event.data)
      .map((event) => {
        try {
          return JSON.parse(event.data) as unknown;
        } catch {
          return event.data;
        }
      });
    return findRpcResponse(messages, matchId) ?? messages[messages.length - 1];
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

async function openUpstreamSse(
  session: SessionState,
  upstream: string,
  clientRes?: ServerResponse,
): Promise<void> {
  if (session.ssePostUrl && !clientRes) return;
  session.mode = 'sse';
  const sseUrl = sseEndpointFor(upstream);
  const response = await fetch(sseUrl, { headers: { accept: 'text/event-stream', ...upstreamAuthHeaders() } });
  if (!response.ok || !response.body) {
    throw new Error(`Upstream SSE GET ${sseUrl} failed with HTTP ${response.status}`);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';

  const pump = async () => {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split('\n\n');
      buf = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSseBlock(part);
        if (!event) continue;
        if (event.event === 'endpoint' && event.data) {
          session.ssePostUrl = new URL(event.data, sseUrl).toString();
          const rewritten = `/message?sessionId=${encodeURIComponent(session.clientId)}`;
          const frame = `event: endpoint\ndata: ${rewritten}\n\n`;
          clientRes?.write(frame);
          for (const client of session.sseClients) {
            if (client !== clientRes) client.write(frame);
          }
          continue;
        }
        let parsed: unknown = event.data;
        try {
          parsed = JSON.parse(event.data) as unknown;
        } catch {
          parsed = event.data;
        }
        if (isJsonRpcMessage(parsed) && parsed.id !== undefined && parsed.id !== null) {
          const waiter = session.sseWaiters.get(String(parsed.id));
          if (waiter) {
            session.sseWaiters.delete(String(parsed.id));
            waiter.resolve(parsed);
            continue;
          }
          if (parsed.method) {
            const auth = session.inspector.authorizeServerRequest(parsed.method);
            if (!auth.allowed) {
              log(`blocked server-initiated ${parsed.method}`);
              continue;
            }
          } else {
            log(`dropped unmatched upstream SSE response id=${String(parsed.id)}`);
            continue;
          }
        }
        const frame = formatSse({ ...event, data: typeof parsed === 'string' ? parsed : JSON.stringify(parsed) });
        clientRes?.write(frame);
        for (const client of session.sseClients) {
          if (client !== clientRes) client.write(frame);
        }
      }
    }
  };

  void pump();
  const started = Date.now();
  while (!session.ssePostUrl && Date.now() - started < 5000) {
    await new Promise((r) => setTimeout(r, 20));
  }
  if (!session.ssePostUrl) {
    throw new Error('Timed out waiting for upstream SSE endpoint event.');
  }
}

function sseEndpointFor(upstream: string): string {
  if (upstream.endsWith('/sse')) return upstream;
  try {
    const url = new URL(upstream);
    if (url.pathname === '/' || url.pathname === '') {
      url.pathname = '/sse';
      return url.toString();
    }
    if (url.pathname.endsWith('/mcp')) {
      url.pathname = url.pathname.replace(/\/mcp$/, '/sse');
      return url.toString();
    }
    return upstream;
  } catch {
    return upstream;
  }
}

async function pipeSse(
  body: ReadableStream<Uint8Array>,
  res: ServerResponse,
  session: SessionState,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split('\n\n');
      buf = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSseBlock(part);
        if (!event) continue;
        let parsed: unknown = event.data;
        try {
          parsed = JSON.parse(event.data) as unknown;
        } catch {
          parsed = event.data;
        }
        if (isJsonRpcMessage(parsed) && parsed.method) {
          const auth = session.inspector.authorizeServerRequest(parsed.method);
          if (!auth.allowed) {
            log(`blocked server-initiated ${parsed.method} on GET stream`);
            continue;
          }
        }
        if (isJsonRpcMessage(parsed) && parsed.method === undefined && parsed.id !== undefined) {
          log(`dropped unmatched GET stream response id=${String(parsed.id)}`);
          continue;
        }
        res.write(formatSse({ ...event, data: typeof parsed === 'string' ? parsed : JSON.stringify(parsed) }));
      }
    }
  } finally {
    res.end();
  }
}

function parseSse(text: string): SseEvent[] {
  return text
    .split('\n\n')
    .map(parseSseBlock)
    .filter((event): event is SseEvent => event !== null);
}

function parseSseBlock(block: string): SseEvent | null {
  const lines = block.split(/\r?\n/);
  const event: SseEvent = { data: '' };
  const data: string[] = [];
  for (const line of lines) {
    if (line.startsWith('event:')) event.event = line.slice(6).trim();
    else if (line.startsWith('data:')) data.push(line.slice(5).trim());
    else if (line.startsWith('id:')) event.id = line.slice(3).trim();
  }
  event.data = data.join('\n');
  if (!event.data && !event.event) return null;
  return event;
}

function formatSse(event: SseEvent): string {
  const lines = [];
  if (event.event) lines.push(`event: ${event.event}`);
  if (event.id) lines.push(`id: ${event.id}`);
  lines.push(`data: ${event.data}`);
  return lines.join('\n') + '\n\n';
}

function findRpcResponse(messages: unknown[], id: unknown): unknown {
  for (const message of messages) {
    if (isJsonRpcMessage(message) && (id === undefined || message.id === id)) return message;
    if (Array.isArray(message)) {
      const nested = findRpcResponse(message, id);
      if (nested) return nested;
    }
  }
  return undefined;
}

function containsInitialize(parsed: unknown): boolean {
  const items = Array.isArray(parsed) ? parsed : [parsed];
  return items.some((item) => isJsonRpcMessage(item) && item.method === 'initialize');
}

function isInitialize(body: unknown): boolean {
  return isJsonRpcMessage(body) && body.method === 'initialize';
}

function headerSession(req: IncomingMessage): string | undefined {
  const value = req.headers['mcp-session-id'];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
