/**
 * stdio MCP proxy.
 *
 * Speaks newline-delimited JSON-RPC to the client on this process's stdio
 * and runs the real server as a child. Only tools/list and tools/call are
 * inspected; every other frame is forwarded unchanged.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import {
  extractToolResultText,
  FrameReader,
  isJsonRpcMessage,
  isNotification,
  isRequest,
  isResponse,
  jsonRpcResult,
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
    env: process.env,
  });

  if (!child.stdin || !child.stdout || !child.stderr) {
    throw new Error('Failed to open stdio pipes to the upstream MCP server.');
  }

  child.stderr.on('data', (chunk: Buffer) => {
    process.stderr.write(chunk);
  });

  const pending = new Map<string, Pending>();
  const inspector = new SessionInspector(policy, async (name, toolArgs) => {
    const id = `cerberus-fwd-${nextForwardId()}`;
    const response = await forwardRequest(child, pending, {
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name, arguments: toolArgs },
    });
    if (response.error) {
      return { raw: response, text: JSON.stringify(response.error) };
    }
    return { raw: response.result, text: extractToolResultText(response.result) };
  });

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
        void handleChildMessage(raw, pending);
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
        void handleClientMessage(raw, child, pending, inspector);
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

async function handleChildMessage(raw: unknown, pending: Map<string, Pending>): Promise<void> {
  const batch = Array.isArray(raw) ? raw : [raw];
  const passthrough: unknown[] = [];
  for (const item of batch) {
    if (!isJsonRpcMessage(item)) {
      passthrough.push(item);
      continue;
    }
    if (isResponse(item) && pending.has(pendingKey(item.id))) {
      const waiter = pending.get(pendingKey(item.id));
      pending.delete(pendingKey(item.id));
      waiter?.resolve(item);
      continue;
    }
    passthrough.push(item);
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
  inspector: SessionInspector,
): Promise<void> {
  if (Array.isArray(raw)) {
    const replies: unknown[] = [];
    for (const item of raw) {
      const reply = await dispatchClientMessage(item, child, pending, inspector);
      if (reply !== undefined) replies.push(reply);
    }
    if (replies.length > 0) writeFrame(process.stdout, replies);
    return;
  }
  const reply = await dispatchClientMessage(raw, child, pending, inspector);
  if (reply !== undefined) writeFrame(process.stdout, reply);
}

async function dispatchClientMessage(
  raw: unknown,
  child: ChildProcess,
  pending: Map<string, Pending>,
  inspector: SessionInspector,
): Promise<unknown | undefined> {
  if (!isJsonRpcMessage(raw)) {
    if (child.stdin) writeFrame(child.stdin, raw);
    return undefined;
  }

  if (isNotification(raw) || (!isRequest(raw) && !isResponse(raw))) {
    if (child.stdin) writeFrame(child.stdin, raw);
    return undefined;
  }

  if (isResponse(raw)) {
    if (child.stdin) writeFrame(child.stdin, raw);
    return undefined;
  }

  if (raw.method === 'tools/call') {
    const params = raw.params;
    const name = isJsonRpcMessage(params) && typeof (params as { name?: unknown }).name === 'string'
      ? (params as { name: string }).name
      : isObjectName(params);
    const args = extractArgs(params);
    if (!name) {
      if (child.stdin) writeFrame(child.stdin, raw);
      return undefined;
    }
    try {
      const decision = await inspector.handleToolCall(name, args);
      return jsonRpcResult(raw.id, decision.result);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return jsonRpcResult(raw.id, {
        isError: true,
        content: [{ type: 'text', text: `Cerberus proxy error: ${message}` }],
      });
    }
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

  try {
    return await forwardRequest(child, pending, raw);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { jsonrpc: '2.0', id: raw.id ?? null, error: { code: -32603, message } };
  }
}

function isObjectName(params: unknown): string | undefined {
  if (params && typeof params === 'object' && 'name' in params && typeof (params as { name: unknown }).name === 'string') {
    return (params as { name: string }).name;
  }
  return undefined;
}

function extractArgs(params: unknown): Record<string, unknown> {
  if (params && typeof params === 'object' && 'arguments' in params) {
    const args = (params as { arguments: unknown }).arguments;
    if (args && typeof args === 'object' && !Array.isArray(args)) {
      return args as Record<string, unknown>;
    }
  }
  return {};
}
