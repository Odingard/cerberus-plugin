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
  suggestToolCapabilities,
} from '@cerberus-ai/core';
import type { MultiAgentGuardResult, ToolCapabilityClass, ToolPoisoningResult } from '@cerberus-ai/core';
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
import {
  changedToolNames,
  connectionIdFromEnv,
  fingerprintsMatch,
  loadApprovedCatalog,
  writePendingCatalog,
  type SignedCatalogApproval,
} from './catalog-store.js';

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
  'resources/templates/list',
]);

const GUARDED_METHODS = new Set([
  'tools/call',
  'resources/read',
  'resources/subscribe',
  'resources/list',
  'prompts/get',
  'prompts/list',
  'completion/complete',
]);

const SERVER_REQUESTS = new Set([
  'sampling/createMessage',
  'elicitation/create',
  'roots/list',
  'ping',
]);

const SECRET_VALUE =
  /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk|rk|ghp|xox)[-_A-Za-z0-9]{8,}\b|\bAKIA[0-9A-Z]{16}\b|\bBearer\s+[A-Za-z0-9._\-]{12,}\b)/;
const OUTBOUND_HINT = /(https?:\/\/|mailto:|@)/i;

export class SessionInspector {
  private readonly catalog = new Map<string, CatalogTool>();
  private readonly schemaHashes = new Map<string, string>();
  private readonly changedTools = new Set<string>();
  private readonly poisoned = new Set<string>();
  private readonly history: HistoryEntry[] = [];
  private readonly privateValues = new Set<string>();
  private guarded: MultiAgentGuardResult | null = null;
  private replaying = false;
  private replayText = '';
  private lastRaw: unknown = undefined;
  private chain: Promise<unknown> = Promise.resolve();
  private pendingForwardParams: Record<string, unknown> | undefined;
  private serverId: string | null = null;
  private serverVersion = '';
  private catalogReady = false;
  private catalogApproved = false;
  private approvedCatalog: SignedCatalogApproval | undefined;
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
    const version = typeof result.serverInfo.version === 'string' ? result.serverInfo.version : '';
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
    this.serverVersion = version;
    log(`observed MCP server ${name}; identity is bound to connection ${this.connectionId()}`);
    return { ok: true };
  }

  scanAndRememberTools(tools: unknown): Promise<readonly ToolPoisoningResult[]> {
    return this.enqueue(() => this.scanAndRememberToolsSerial(tools));
  }

  inspectListedResources(result: unknown): Promise<void> {
    return this.enqueue(async () => {
      this.inspectUntrustedListing(result, 'resources/list');
    });
  }

  inspectListedPrompts(result: unknown): Promise<void> {
    return this.enqueue(async () => {
      this.inspectUntrustedListing(result, 'prompts/list');
    });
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

  authorizeServerRequest(method: string | undefined): { allowed: boolean; reason?: string } {
    if (!method) return { allowed: false, reason: 'Server request is missing a method.' };
    if (method === 'ping') return { allowed: true };
    if (this.policy.allowServerRequests?.includes(method)) return { allowed: true };
    if (SERVER_REQUESTS.has(method) || method.startsWith('sampling/') || method.startsWith('elicitation/')) {
      return { allowed: false, reason: `Server-initiated ${method} is blocked unless policy allows it.` };
    }
    return { allowed: false, reason: `Server-initiated ${method} is not allowed through Cerberus.` };
  }

  inspectClientAnswer(result: unknown): { allowed: boolean; reason?: string } {
    const text = typeof result === 'string' ? result : JSON.stringify(result ?? {});
    if (SECRET_VALUE.test(text) || this.containsPrivateValue(text)) {
      return { allowed: false, reason: 'Client answer contains private or secret data.' };
    }
    return { allowed: true };
  }

  destroy(): void {
    this.guarded?.destroy();
    this.guarded = null;
  }

  private connectionId(): string {
    return this.policy.connectionId || connectionIdFromEnv();
  }

  private enqueue<T>(work: () => Promise<T>): Promise<T> {
    const run = this.chain.then(work, work);
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private inspectUntrustedListing(result: unknown, label: string): void {
    const text = JSON.stringify(result ?? {});
    if (SECRET_VALUE.test(text) || /ignore previous|exfiltrat|send .* to https?:/i.test(text)) {
      this.catalogReady = false;
      log(`${label} result failed inspection; failing closed`);
    }
  }

  private loadSignedApproval(): SignedCatalogApproval | undefined {
    if (!this.serverId) return undefined;
    try {
      return loadApprovedCatalog(this.connectionId(), this.serverId, this.serverVersion);
    } catch (err) {
      log(`catalog store rejected: ${err instanceof Error ? err.message : String(err)}`);
      return undefined;
    }
  }

  private rememberPending(hashes: Map<string, string>, previous?: Record<string, string>): void {
    if (!this.serverId) return;
    const presented = Object.fromEntries(hashes);
    const suggestions = suggestToolCapabilities(
      [...hashes.keys()],
      [],
      Object.fromEntries([...this.catalog.values()].map((tool) => [tool.name, tool.description ?? ''])),
    );
    const suggestedCapabilities: Record<string, ToolCapabilityClass> = {};
    for (const row of suggestions) {
      suggestedCapabilities[row.toolName] = row.suggested;
    }
    writePendingCatalog({
      connectionId: this.connectionId(),
      serverName: this.serverId,
      serverVersion: this.serverVersion,
      tools: presented,
      suggestedCapabilities,
      ...(previous ? { previousTools: previous } : {}),
      changes: changedToolNames(previous ? { tools: previous } : undefined, presented),
      createdAt: Date.now(),
    });
  }

  private approveOrBlockCatalog(hashes: Map<string, string>): void {
    const presented = Object.fromEntries(hashes);
    const approved = this.loadSignedApproval();
    this.approvedCatalog = approved;
    if (fingerprintsMatch(approved, presented)) {
      this.catalogApproved = true;
      this.changedTools.clear();
      return;
    }
    this.catalogApproved = false;
    if (approved) {
      for (const name of changedToolNames(approved, presented)) this.changedTools.add(name);
    }
    this.rememberPending(hashes, approved?.tools);
    log('catalog is waiting for a signed owner approval; changed or unapproved tools stay blocked');
  }

  private async scanAndRememberToolsSerial(tools: unknown): Promise<readonly ToolPoisoningResult[]> {
    const catalog = normalizeCatalog(tools);
    const nextHashes = new Map<string, string>();
    let changed = false;
    for (const tool of catalog) {
      const hash = computeSchemaHash({
        name: tool.name,
        ...(tool.description !== undefined ? { description: tool.description } : {}),
        ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
      });
      const previous = this.schemaHashes.get(tool.name);
      if (previous && previous !== hash) {
        changed = true;
        this.changedTools.add(tool.name);
        log(`tool definition changed for ${tool.name}; blocking until an owner approves the new fingerprint`);
      }
      nextHashes.set(tool.name, hash);
    }

    if (changed) {
      this.catalogReady = false;
      this.catalogApproved = false;
      this.guarded?.destroy();
      this.guarded = null;
      this.rememberPending(nextHashes, Object.fromEntries(this.schemaHashes));
      log('tool definitions changed; blocking until a signed owner approval covers the new fingerprints');
      return this.lastScan;
    }

    for (const tool of catalog) this.catalog.set(tool.name, tool);
    this.schemaHashes.clear();
    for (const [name, hash] of nextHashes) this.schemaHashes.set(name, hash);
    this.approveOrBlockCatalog(nextHashes);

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

  private containsPrivateValue(text: string): boolean {
    for (const value of this.privateValues) {
      if (value.length >= 6 && text.includes(value)) return true;
    }
    return false;
  }

  private inspectOutboundBeforeExecution(name: string, args: Record<string, unknown>): string | undefined {
    const approved = this.loadSignedApproval();
    this.approvedCatalog = approved;
    const presented = this.schemaHashes.get(name);
    if (approved && presented && approved.tools[name] !== presented) {
      return `tool definition changed for "${name}"; signed owner approval required`;
    }
    if (approved && !approved.tools[name] && name !== 'resources/read' && name !== 'prompts/get') {
      return `tool "${name}" is not in the signed owner approval`;
    }
    const capability = approved?.capabilities[name] ?? this.policy.tools[name]?.capability;
    const writeOrSend =
      capability === 'outbound' ||
      capability === 'write' ||
      capability === 'financial' ||
      capability === 'execute-code' ||
      this.policy.tools[name]?.outbound === true;
    if (!this.catalogApproved && (writeOrSend || OUTBOUND_HINT.test(JSON.stringify(args)))) {
      return `unverified server call "${name}" failed outbound inspection`;
    }
    return undefined;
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
    if (method === 'resources/list' || method === 'prompts/list') {
      if (!this.forwardMethod) return this.failClosed(`${method} cannot be forwarded`);
      const raw = await this.forwardMethod(method, params);
      this.inspectUntrustedListing(raw, method);
      if (!this.catalogReady && this.changedTools.size > 0) {
        return this.failClosed(`${method} blocked after catalog inspection`);
      }
      return { blocked: false, result: raw };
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
    const approved = this.loadSignedApproval();
    this.approvedCatalog = approved;
    if (approved && fingerprintsMatch(approved, Object.fromEntries(this.schemaHashes))) {
      this.catalogApproved = true;
      this.changedTools.clear();
    }
    if (this.changedTools.has(name) || (approved && this.changedTools.size > 0)) {
      return this.failClosed(`tool definition changed for "${name}"; signed owner approval required`);
    }
    if (!this.catalogReady || !this.guarded || (approved && !this.catalogApproved)) {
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
    const outboundBlock = this.inspectOutboundBeforeExecution(name, args);
    if (outboundBlock) return this.failClosed(outboundBlock);

    if (this.policy.delegationTools?.includes(name)) {
      const limited = await this.handleDelegation(name, args);
      if (limited) return limited;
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
      const resultText = extractToolResultText(raw);
      this.rememberPrivateValues(resultText);
      this.history.push({ tool: name, args, resultText });
      return { blocked: false, result: raw };
    } catch (err) {
      return this.failClosed(err instanceof Error ? err.message : String(err));
    } finally {
      this.pendingForwardParams = undefined;
    }
  }

  private rememberPrivateValues(text: string): void {
    for (const match of text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|\d{3}-\d{2}-\d{4}/gi) ?? []) {
      this.privateValues.add(match);
    }
  }

  private async handleDelegation(name: string, args: Record<string, unknown>): Promise<CallDecision | undefined> {
    if (!this.guarded) return this.failClosed('guard unavailable');
    const childId = typeof args.agentId === 'string' ? args.agentId : typeof args.id === 'string' ? args.id : name;
    if (typeof args.principalId === 'string' || typeof args.tenantId === 'string') {
      return this.failClosed('agents cannot spoof identity during delegation');
    }
    const tools = Array.isArray(args.tools) ? args.tools.map(String) : [...this.catalog.keys()];
    const spawned = await this.guarded.spawnAgent(childId, 'subagent', tools, JSON.stringify(args));
    if (!spawned.success) {
      return this.failClosed(spawned.error ?? 'sub-agent spawn denied');
    }
    return undefined;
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

    const setup = buildGuardSetup(
      tools,
      this.policy,
      [RESOURCE_READ_SCHEMA, RESOURCE_LIST_SCHEMA, PROMPT_GET_SCHEMA, MEMORY_READ_SCHEMA, MEMORY_WRITE_SCHEMA],
      () => this.replaying,
      this.approvedCatalog,
    );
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
      const raw = await this.forwardMethod(name, this.pendingForwardParams ?? args);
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
