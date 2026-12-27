/** JSON-RPC helpers and MCP tool-result text extraction. */

export type JsonRpcId = string | number | null;

export interface JsonRpcMessage {
  jsonrpc?: string;
  id?: JsonRpcId;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: unknown;
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function isJsonRpcMessage(value: unknown): value is JsonRpcMessage {
  return isObject(value);
}

export function isRequest(msg: JsonRpcMessage): boolean {
  return typeof msg.method === 'string' && msg.id !== undefined && msg.id !== null;
}

export function isNotification(msg: JsonRpcMessage): boolean {
  return typeof msg.method === 'string' && (msg.id === undefined || msg.id === null);
}

export function isResponse(msg: JsonRpcMessage): boolean {
  return msg.method === undefined && msg.id !== undefined && ('result' in msg || 'error' in msg);
}

export function parseJsonRpc(text: string): unknown {
  return JSON.parse(text) as unknown;
}

export function encodeJsonRpc(msg: unknown): string {
  return JSON.stringify(msg);
}

/** Pull inspectable text from an MCP tools/call result. Images are skipped. */
export function extractToolResultText(result: unknown): string {
  if (typeof result === 'string') return result;
  if (!isObject(result)) return result === undefined ? '' : JSON.stringify(result);

  const parts: string[] = [];
  const content = result.content;
  if (Array.isArray(content)) {
    for (const item of content) {
      if (!isObject(item)) continue;
      if (item.type === 'text' && typeof item.text === 'string') {
        parts.push(item.text);
        continue;
      }
      if (item.type === 'resource' && isObject(item.resource)) {
        if (typeof item.resource.text === 'string') parts.push(item.resource.text);
        continue;
      }
      if (typeof item.text === 'string') parts.push(item.text);
    }
  }
  if (typeof result.structuredContent !== 'undefined') {
    parts.push(
      typeof result.structuredContent === 'string'
        ? result.structuredContent
        : JSON.stringify(result.structuredContent),
    );
  }
  if (parts.length > 0) return parts.join('\n');
  return JSON.stringify(result);
}

export function toolErrorResult(text: string): Record<string, unknown> {
  return {
    isError: true,
    content: [{ type: 'text', text }],
  };
}

export function jsonRpcResult(id: JsonRpcId | undefined, result: unknown): JsonRpcMessage {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

export function jsonRpcError(id: JsonRpcId | undefined, code: number, message: string): JsonRpcMessage {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

export function hasRequestId(msg: JsonRpcMessage): boolean {
  return msg.id !== undefined && msg.id !== null;
}

export interface ParsedToolCall {
  name: string;
  arguments: Record<string, unknown>;
  forwardParams: Record<string, unknown>;
}

/** Parse tools/call params and keep extra fields such as _meta and task. */
export function parseToolCallParams(params: unknown): ParsedToolCall | { error: string } {
  if (!isObject(params) || typeof params.name !== 'string' || params.name.length === 0) {
    return { error: 'tools/call requires a non-empty tool name' };
  }
  if (params.arguments !== undefined && !isObject(params.arguments)) {
    return { error: 'tools/call arguments must be an object' };
  }
  const args = isObject(params.arguments) ? params.arguments : {};
  return {
    name: params.name,
    arguments: args,
    forwardParams: { ...params, name: params.name, arguments: args },
  };
}

/**
 * Incremental MCP stdio reader. Accepts newline-delimited JSON and
 * Content-Length framed messages.
 */
export class FrameReader {
  private buf = Buffer.alloc(0);

  push(chunk: Buffer | string): unknown[] {
    this.buf = Buffer.concat([this.buf, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    const messages: unknown[] = [];
    while (true) {
      const next = this.readOne();
      if (next === undefined) break;
      messages.push(next);
    }
    return messages;
  }

  private readOne(): unknown | undefined {
    if (this.buf.length === 0) return undefined;
    const asText = this.buf.toString('utf8');
    if (/^content-length:/i.test(asText)) {
      const headerEnd = this.buf.indexOf('\r\n\r\n');
      if (headerEnd < 0) return undefined;
      const header = this.buf.subarray(0, headerEnd).toString('utf8');
      const match = /content-length:\s*(\d+)/i.exec(header);
      if (!match) {
        this.buf = this.buf.subarray(headerEnd + 4);
        return undefined;
      }
      const length = Number(match[1]);
      const bodyStart = headerEnd + 4;
      if (this.buf.length < bodyStart + length) return undefined;
      const body = this.buf.subarray(bodyStart, bodyStart + length).toString('utf8');
      this.buf = this.buf.subarray(bodyStart + length);
      return parseJsonRpc(body);
    }

    const nl = this.buf.indexOf(0x0a);
    if (nl < 0) return undefined;
    const line = this.buf.subarray(0, nl).toString('utf8').replace(/\r$/, '').trim();
    this.buf = this.buf.subarray(nl + 1);
    if (!line) return this.readOne();
    return parseJsonRpc(line);
  }
}

export function writeFrame(stream: NodeJS.WritableStream, msg: unknown): void {
  stream.write(encodeJsonRpc(msg) + '\n');
}
