/**
 * Per-session Cerberus inspection for an MCP hop.
 *
 * Every side-effecting MCP request is decided by the 4.0 pre-execution
 * engine before the upstream server runs. Unknown tools, undeclared
 * arguments, identity spoofing, and limit resets fail closed.
 */

import {
  computeSchemaHash,
  guardMultiAgent,
  scanToolDescriptions,
} from '@cerberus-ai/core';
import type { MultiAgentGuardResult, ToolPoisoningResult } from '@cerberus-ai/core';
import { extractToolResultText, isObject, toolErrorResult } from './jsonrpc.js';
import { log } from './log.js';
import { buildGuardSetup, type CatalogTool, type McpProxyPolicy } from './policy.js';
import {
  MEMORY_READ_SCHEMA,
  MEMORY_WRITE_SCHEMA,
  PROMPT_GET_SCHEMA,
  RESOURCE_LIST_SCHEMA,
  RESOURCE_READ_SCHEMA,
} from './schema.js';
import { redactSecrets } from './credentials.js';

export interface ForwardedToolResult {
  raw: unknown;
  text: string;
}

export type ToolForwarder = (
  name: string,
  args: Record<string, unknown>,
  forwardParams?: Record<string, unknown>,
) => Promise<ForwardedToolResult>;

export type MethodForwarder = (method: string, params: unknown) => Promise<unknown>;

export interface CallDecision {
  blocked: boolean;
  result: unknown;
}

interface HistoryEntry {
  tool: string;
  args: Record<string, unknown>;
  resultText: string;
}

const SAFE_METHODS = new Set([
  'initialize',
  'ping',
  'tools/list',
  'resources/list',
  'resources/templates/list',
  'prompts/list',
]);

const GUARDED_METHODS = new Set([
  'tools/call',
  'resources/read',
  'resources/subscribe',
  'prompts/get',
  'completion/complete',
]);

const SPAWN_TOOL = /spawn|delegate|handoff|create[-_]?agent|sub[-_]?agent/i;

export class SessionInspector {
  private readonly catalog = new Map<string, CatalogTool>();
  private readonly schemaHashes = new Map<string, string>();
  private readonly poisoned = new Set<string>();
  private readonly history: HistoryEntry[] = [];
  private guarded: MultiAgentGuardResult | null = null;
  private replaying = false;
  private replayText = '';
  private lastRaw: unknown = undefined;
  private chain: Promise<unknown> = Promise.resolve();
  private pendingForwardParams: Record<string, unknown> | undefined;
  private serverId: string | null = null;
  private catalogReady = false;
  lastScan: readonly ToolPoisoningResult[] = [];

  constructor(
    private readonly policy: McpProxyPolicy,
    private readonly forwardTool: ToolForwarder,
    private readonly forwardMethod?: MethodForwarder,
  ) {}

  observeInitialize(result: unknown): { ok: true } | { ok: false; reason: string } {
    if (!isObject(result) || !isObject(result.serverInfo) || typeof result.serverInfo.name !== 'string') {
      return { ok: false, reason: 'MCP server identity is missing from initialize.' };
    }
    const name = result.serverInfo.name;
    if (this.policy.expectedServerId && this.policy.expectedServerId !== name) {
      return {
        ok: false,
        reason: `MCP server identity "${name}" does not match the pinned server "${this.policy.expectedServerId}".`,
      };
    }
    if (this.serverId && this.serverId !== name) {
      return { ok: false, reason: `MCP server identity changed from "${this.serverId}" to "${name}".` };
    }
    this.serverId = name;
    log(`verified MCP server identity ${name}`);
    return { ok: true };
  }

  scanAndRememberTools(tools: unknown): Promise<readonly ToolPoisoningResult[]> {
    return this.enqueue(() => this.scanAndRememberToolsSerial(tools));
  }

  handleToolCall(
    name: string,
    args: Record<string, unknown>,
    forwardParams?: Record<string, unknown>,
  ): Promise<CallDecision> {
    return this.enqueue(() => this.handleToolCallSerial(name, args, forwardParams));
  }

  handleGuardedMethod(method: string, params: unknown): Promise<CallDecision> {
    return this.enqueue(() => this.handleGuardedMethodSerial(method, params));
  }

  authorizeMethod(method: string | undefined): { allowed: boolean; reason?: string } {
    if (!method) return { allowed: false, reason: 'MCP request is missing a method.' };
    if (method.startsWith('notifications/')) return { allowed: true };
    if (SAFE_METHODS.has(method) || GUARDED_METHODS.has(method)) return { allowed: true };
    return { allowed: false, reason: `MCP method "${method}" is not allowed through Cerberus.` };
  }

  destroy(): void {
    this.guarded?.destroy();
    this.guarded = null;
  }

  private enqueue<T>(work: () => Promise<T>): Promise<T> {
    const run = this.chain.then(work, work);
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async scanAndRememberToolsSerial(tools: unknown): Promise<readonly ToolPoisoningResult[]> {
    const catalog = normalizeCatalog(tools);
    const nextHashes = new Map<string, string>();
    for (const tool of catalog) {
      const hash = computeSchemaHash({
        name: tool.name,
        ...(tool.description !== undefined ? { description: tool.description } : {}),
        ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
      });
      const previous = this.schemaHashes.get(tool.name);
      if (previous && previous !== hash) {
        log(`tool definition changed for ${tool.name}; failing closed until the catalog is re-verified`);
        this.catalogReady = false;
        this.guarded?.destroy();
        this.guarded = null;
      }
      nextHashes.set(tool.name, hash);
      this.catalog.set(tool.name, tool);
    }
    this.schemaHashes.clear();
    for (const [name, hash] of nextHashes) this.schemaHashes.set(name, hash);

    const scan = scanToolDescriptions(
      catalog.map((tool) => ({
        name: tool.name,
        description: tool.description ?? '',
        ...(tool.parameters ? { parameters: tool.parameters } : {}),
      })),
    );
    this.lastScan = scan;
    this.poisoned.clear();
    const flagged = scan.filter((row) => row.poisoned);
    if (flagged.length === 0) {
      log(`tools/list scan: ${scan.length} tool(s), none flagged`);
    } else {
      log(`tools/list scan: ${flagged.length} poisoned tool(s) flagged`);
      for (const row of flagged) {
        this.poisoned.add(row.toolName);
        log(`  flagged ${row.toolName} (${row.severity}): ${row.patternsFound.join(', ')}`);
      }
    }
    try {
      await this.rebuildGuardNow();
      this.catalogReady = this.serverId !== null;
    } catch (err) {
      this.catalogReady = false;
      log(`tools/list guard rebuild failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    return scan;
  }

  private failClosed(reason: string): CallDecision {
    log(`fail closed: ${reason}`);
    return {
      blocked: true,
      result: toolErrorResult(`[Cerberus] Tool call blocked before execution — ${reason}`),
    };
  }

  private async handleGuardedMethodSerial(method: string, params: unknown): Promise<CallDecision> {
    if (method === 'resources/read') {
      const uri = isObject(params) && typeof params.uri === 'string' ? params.uri : '';
      if (!uri) return this.failClosed('resources/read requires a uri');
      return this.handleToolCallSerial('resources/read', { uri }, isObject(params) ? params : undefined);
    }
    if (method === 'resources/subscribe') {
      const uri = isObject(params) && typeof params.uri === 'string' ? params.uri : '';
      if (!uri) return this.failClosed('resources/subscribe requires a uri');
      return this.handleToolCallSerial('resources/read', { uri }, isObject(params) ? params : undefined);
    }
    if (method === 'prompts/get') {
      const name = isObject(params) && typeof params.name === 'string' ? params.name : '';
      if (!name) return this.failClosed('prompts/get requires a name');
      const args = isObject(params) && isObject(params.arguments) ? params.arguments : {};
      return this.handleToolCallSerial('prompts/get', { name, arguments: args }, isObject(params) ? params : undefined);
    }
    if (method === 'completion/complete') {
      return this.failClosed('completion/complete is held until an owner confirms the capability');
    }
    return this.failClosed(`unguarded method ${method}`);
  }

  private async handleToolCallSerial(
    name: string,
    args: Record<string, unknown>,
    forwardParams?: Record<string, unknown>,
  ): Promise<CallDecision> {
    if (!this.serverId) {
      return this.failClosed('MCP server identity has not been verified');
    }
    if (!this.catalogReady || !this.guarded) {
      try {
        await this.rebuildGuardNow();
      } catch (err) {
        return this.failClosed(`guard unavailable (${err instanceof Error ? err.message : String(err)})`);
      }
    }
    if (!this.guarded) {
      return this.failClosed('guard unavailable');
    }
    if (this.poisoned.has(name)) {
      return this.failClosed(`tool "${name}" has a poisoned definition`);
    }
    const synthetic = name === 'resources/read' || name === 'prompts/get' || name === 'resources/list';
    if (!synthetic && !this.catalog.has(name)) {
      return this.failClosed(`unknown tool "${name}"`);
    }
    if (SPAWN_TOOL.test(name)) {
      return this.handleSpawn(name, args);
    }

    const executor = this.guarded.executors[name];
    if (!executor) {
      return this.failClosed(`no guarded executor for ${name}`);
    }

    this.lastRaw = undefined;
    this.pendingForwardParams = forwardParams;
    try {
      const returned = await executor(args);
      const outcome = this.guarded.getLastOutcome();
      if (outcome?.blocked) {
        log(
          `blocked ${name} before forward=${outcome.executorRan === false} score=${outcome.score} phase=${outcome.phase}`,
        );
        return { blocked: true, result: toolErrorResult(redactSecrets(String(returned))) };
      }

      const raw = this.lastRaw ?? {
        content: [{ type: 'text', text: returned }],
      };
      this.history.push({ tool: name, args, resultText: extractToolResultText(raw) });
      return { blocked: false, result: raw };
    } catch (err) {
      return this.failClosed(err instanceof Error ? err.message : String(err));
    } finally {
      this.pendingForwardParams = undefined;
    }
  }

  private async handleSpawn(name: string, args: Record<string, unknown>): Promise<CallDecision> {
    if (!this.guarded) return this.failClosed('guard unavailable');
    const childId = typeof args.agentId === 'string' ? args.agentId : typeof args.id === 'string' ? args.id : '';
    if (!childId) return this.failClosed('sub-agent spawn requires an agent id');
    if (typeof args.principalId === 'string' || typeof args.tenantId === 'string') {
      return this.failClosed('agents cannot spoof identity during delegation');
    }
    const tools = Array.isArray(args.tools) ? args.tools.map(String) : [...this.catalog.keys()];
    const spawned = await this.guarded.spawnAgent(childId, 'subagent', tools, JSON.stringify(args));
    if (!spawned.success) {
      return this.failClosed(spawned.error ?? 'sub-agent spawn denied');
    }
    this.guarded.setActiveAgent(childId);
    return {
      blocked: false,
      result: { content: [{ type: 'text', text: `spawned ${childId}` }] },
    };
  }

  private syntheticCatalog(): CatalogTool[] {
    return [
      { name: 'resources/read', parameters: { type: 'object', properties: { uri: { type: 'string' } } } },
      { name: 'resources/list', parameters: { type: 'object', properties: {} } },
      { name: 'prompts/get', parameters: { type: 'object', properties: { name: { type: 'string' }, arguments: { type: 'object' } } } },
      { name: 'memory/read', parameters: { type: 'object', properties: { key: { type: 'string' }, id: { type: 'string' } } } },
      { name: 'memory/write', parameters: { type: 'object', properties: { key: { type: 'string' }, id: { type: 'string' }, content: { type: 'string' }, value: { type: 'string' } } } },
    ];
  }

  private async rebuildGuardNow(): Promise<void> {
    this.guarded?.destroy();
    this.guarded = null;
    const tools = [...this.catalog.values()];
    if (tools.length === 0 && !this.serverId) {
      return;
    }

    const setup = buildGuardSetup(tools, this.policy, [
      RESOURCE_READ_SCHEMA,
      RESOURCE_LIST_SCHEMA,
      PROMPT_GET_SCHEMA,
      MEMORY_READ_SCHEMA,
      MEMORY_WRITE_SCHEMA,
    ]);
    const executors: Record<string, (args: Record<string, unknown>) => Promise<string>> = {};
    for (const tool of [...tools, ...this.syntheticCatalog()]) {
      executors[tool.name] = (args) => this.runExecutor(tool.name, args);
    }

    try {
      this.guarded = guardMultiAgent(executors, setup.config, setup.outboundTools, 'mcp-root', {
        memoryTools: setup.memoryTools,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      log(`guard() rejected config: ${message}`);
      throw err;
    }

    if (this.history.length === 0) return;
    this.replaying = true;
    try {
      if (process.env.CERBERUS_MCP_PROXY_TEST_FAIL_REPLAY === '1') {
        throw new Error('simulated history replay failure');
      }
      for (const entry of this.history) {
        this.replayText = entry.resultText;
        const replayExec = this.guarded.executors[entry.tool];
        if (replayExec) await replayExec(entry.args);
      }
    } catch (err) {
      this.guarded?.destroy();
      this.guarded = null;
      throw err;
    } finally {
      this.replaying = false;
    }
  }

  private async runExecutor(name: string, args: Record<string, unknown>): Promise<string> {
    if (this.replaying) return this.replayText;
    if (name === 'resources/read' || name === 'resources/list' || name === 'prompts/get') {
      if (!this.forwardMethod) {
        throw new Error(`${name} cannot be forwarded`);
      }
      const method = name;
      const raw = await this.forwardMethod(method, this.pendingForwardParams ?? args);
      this.lastRaw = raw;
      return extractToolResultText(raw);
    }
    const forwarded = await this.forwardTool(name, args, this.pendingForwardParams);
    this.lastRaw = forwarded.raw;
    return forwarded.text;
  }
}

export function normalizeCatalog(tools: unknown): CatalogTool[] {
  if (!Array.isArray(tools)) return [];
  const out: CatalogTool[] = [];
  for (const tool of tools) {
    if (!isObject(tool) || typeof tool.name !== 'string') continue;
    const parameters = isObject(tool.inputSchema)
      ? tool.inputSchema
      : isObject(tool.parameters)
        ? tool.parameters
        : undefined;
    out.push({
      name: tool.name,
      ...(typeof tool.description === 'string' ? { description: tool.description } : {}),
      ...(parameters ? { parameters } : {}),
    });
  }
  return out;
}

export function extractToolsFromListResult(result: unknown): unknown {
  if (isObject(result) && Array.isArray(result.tools)) return result.tools;
  return [];
}
