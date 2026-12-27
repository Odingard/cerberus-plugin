/**
 * stdio MCP proxy.
 *
 * Speaks newline-delimited JSON-RPC to the client on this process's stdio
 * and runs the real server as a child. Only tools/list and tools/call are
 * inspected; every other frame is forwarded unchanged.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { childEnvWithoutProxySecrets } from './credentials.js';
import {
  extractToolResultText,
  FrameReader,
  hasRequestId,
  isJsonRpcMessage,
  isNotification,
  isRequest,
  isResponse,
  jsonRpcError,
  jsonRpcResult,
  parseToolCallParams,
  writeFrame,
  type JsonRpcMessage,
} from './jsonrpc.js';
import { SessionInspector, extractToolsFromListResult } from './inspect.js';
import { log } from './log.js';
import type { McpProxyPolicy } from './policy.js';

interface Pending {
  resolve: (msg: JsonRpcMessage) => void;
  reject: (err: Error) => void;
}

export async function runStdioProxy(command: string, args: string[], policy: McpProxyPolicy): Promise<number> {
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: childEnvWithoutProxySecrets(process.env),
  });

  if (!child.stdin || !child.stdout || !child.stderr) {
    throw new Error('Failed to open stdio pipes to the upstream MCP server.');
  }

  child.stderr.on('data', (chunk: Buffer) => {
    process.stderr.write(chunk);
  });

  const pending = new Map<string, Pending>();
  const pendingServer = new Map<string, string>();
  const inspector = new SessionInspector(
    policy,
    async (name, toolArgs, forwardParams) => {
      const id = `cerberus-fwd-${nextForwardId()}`;
      const response = await forwardRequest(child, pending, {
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: forwardParams ?? { name, arguments: toolArgs },
      });
      if (response.error) {
        return { raw: response, text: JSON.stringify(response.error) };
      }
      return { raw: response.result, text: extractToolResultText(response.result) };
    },
    async (method, params) => {
      const id = `cerberus-fwd-${nextForwardId()}`;
      const response = await forwardRequest(child, pending, {
        jsonrpc: '2.0',
        id,
        method,
        params,
      });
      if (response.error) return response;
      return response.result;
    },
  );

  const clientReader = new FrameReader();
  const childReader = new FrameReader();
  let clientClosed = false;

  const exitCode: number = await new Promise((resolve) => {
    const finish = (code: number) => {
      inspector.destroy();
      resolve(code);
    };

    child.on('error', (err) => {
      log(`upstream failed to start: ${err.message}`);
      finish(1);
    });

    child.on('exit', (code, signal) => {
      const resolved = code ?? (signal ? 1 : 0);
      if (!clientClosed) {
        log(`upstream exited with code ${resolved}`);
      }
      finish(resolved);
    });

    child.stdout.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = childReader.push(chunk);
      } catch (err) {
        log(`upstream stdout parse error: ${err instanceof Error ? err.message : String(err)}`);
        return;
      }
      for (const raw of messages) {
        void handleChildMessage(raw, pending, pendingServer, inspector, child);
      }
    });

    process.stdin.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = clientReader.push(chunk);
      } catch {
        writeFrame(process.stdout, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        return;
      }
      for (const raw of messages) {
        void handleClientMessage(raw, child, pending, pendingServer, inspector);
      }
    });

    process.stdin.on('end', () => {
      clientClosed = true;
      child.stdin?.end();
    });

    const shutdown = () => {
      clientClosed = true;
      if (!child.killed) child.kill('SIGTERM');
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  });

  return exitCode;
}

let forwardSeq = 0;
function nextForwardId(): number {
  forwardSeq += 1;
  return forwardSeq;
}

function pendingKey(id: unknown): string {
  return String(id);
}

function forwardRequest(
  child: ChildProcess,
  pending: Map<string, Pending>,
  msg: JsonRpcMessage,
): Promise<JsonRpcMessage> {
  return new Promise((resolve, reject) => {
    pending.set(pendingKey(msg.id), { resolve, reject });
    if (!child.stdin) {
      reject(new Error('upstream stdin is closed'));
      return;
    }
    writeFrame(child.stdin, msg);
  });
}

async function handleChildMessage(
  raw: unknown,
  pending: Map<string, Pending>,
  pendingServer: Map<string, string>,
  inspector: SessionInspector,
  child: ChildProcess,
): Promise<void> {
  const batch = Array.isArray(raw) ? raw : [raw];
  const passthrough: unknown[] = [];
  for (const item of batch) {
    if (!isJsonRpcMessage(item)) {
      log('dropped non-JSON-RPC upstream frame');
      continue;
    }
    if (isResponse(item)) {
      if (pending.has(pendingKey(item.id))) {
        const waiter = pending.get(pendingKey(item.id));
        pending.delete(pendingKey(item.id));
        waiter?.resolve(item);
        continue;
      }
      log(`dropped unmatched upstream response id=${String(item.id)}`);
      continue;
    }
    if (isRequest(item) || (typeof item.method === 'string' && item.id !== undefined && item.id !== null)) {
      const auth = inspector.authorizeServerRequest(item.method);
      if (!auth.allowed) {
        log(`blocked server-initiated ${item.method}`);
        if (child.stdin) {
          writeFrame(child.stdin, jsonRpcError(item.id, -32601, auth.reason ?? 'server request blocked'));
        }
        continue;
      }
      pendingServer.set(pendingKey(item.id), item.method ?? '');
      passthrough.push(item);
      continue;
    }
    if (isNotification(item)) {
      passthrough.push(item);
      continue;
    }
    log('dropped unrecognized upstream frame');
  }
  if (passthrough.length === 1 && !Array.isArray(raw)) {
    writeFrame(process.stdout, passthrough[0]);
  } else if (passthrough.length > 0) {
    writeFrame(process.stdout, Array.isArray(raw) ? passthrough : passthrough[0]);
  }
}

async function handleClientMessage(
  raw: unknown,
  child: ChildProcess,
  pending: Map<string, Pending>,
  pendingServer: Map<string, string>,
  inspector: SessionInspector,
): Promise<void> {
  if (Array.isArray(raw)) {
    const replies: unknown[] = [];
    for (const item of raw) {
      const reply = await dispatchClientMessage(item, child, pending, pendingServer, inspector);
      if (reply !== undefined) replies.push(reply);
    }
    if (replies.length > 0) writeFrame(process.stdout, replies);
    return;
  }
  const reply = await dispatchClientMessage(raw, child, pending, pendingServer, inspector);
  if (reply !== undefined) writeFrame(process.stdout, reply);
}

async function dispatchClientMessage(
  raw: unknown,
  child: ChildProcess,
  pending: Map<string, Pending>,
  pendingServer: Map<string, string>,
  inspector: SessionInspector,
): Promise<unknown | undefined> {
  if (!isJsonRpcMessage(raw)) {
    log('rejected non-JSON-RPC frame');
    return undefined;
  }

  const auth = inspector.authorizeMethod(raw.method);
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
    try {
      const decision = await inspector.handleToolCall(parsed.name, parsed.arguments, parsed.forwardParams);
      return jsonRpcResult(raw.id, decision.result);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return jsonRpcResult(raw.id, {
        isError: true,
        content: [{ type: 'text', text: `Cerberus proxy error: ${message}` }],
      });
    }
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
    const decision = await inspector.handleGuardedMethod(raw.method, raw.params);
    return jsonRpcResult(raw.id, decision.result);
  }

  if (isNotification(raw) || (!isRequest(raw) && !isResponse(raw))) {
    if (child.stdin) writeFrame(child.stdin, raw);
    return undefined;
  }

  if (isResponse(raw)) {
    if (!pendingServer.has(pendingKey(raw.id))) {
      log(`dropped unmatched client response id=${String(raw.id)}`);
      return undefined;
    }
    pendingServer.delete(pendingKey(raw.id));
    const inspected = inspector.inspectClientAnswer(raw.result ?? raw.error);
    if (!inspected.allowed) {
      log(`blocked client answer: ${inspected.reason}`);
      if (child.stdin) {
        writeFrame(child.stdin, jsonRpcError(raw.id, -32002, inspected.reason ?? 'client answer blocked'));
      }
      return undefined;
    }
    if (child.stdin) writeFrame(child.stdin, raw);
    return undefined;
  }

  if (raw.method === 'tools/list') {
    try {
      const response = await forwardRequest(child, pending, raw);
      if (response.result) {
        await inspector.scanAndRememberTools(extractToolsFromListResult(response.result));
      }
      return response;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return { jsonrpc: '2.0', id: raw.id ?? null, error: { code: -32603, message } };
    }
  }

  if (raw.method === 'initialize') {
    try {
      const response = await forwardRequest(child, pending, raw);
      const verified = inspector.observeInitialize(response.result);
      if (!verified.ok) {
        return jsonRpcError(raw.id, -32001, verified.reason);
      }
      return response;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return { jsonrpc: '2.0', id: raw.id ?? null, error: { code: -32603, message } };
    }
  }

  try {
    return await forwardRequest(child, pending, raw);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { jsonrpc: '2.0', id: raw.id ?? null, error: { code: -32603, message } };
  }
}

