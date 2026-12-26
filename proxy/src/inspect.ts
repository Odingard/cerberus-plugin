/**
 * Per-session Cerberus inspection for an MCP hop.
 *
 * tools/list responses are scanned with scanToolDescriptions.
 * tools/call is mapped onto guard(): outbound trifecta calls are
 * interrupted in preflight, before the upstream executor runs.
 * Catalog rebuilds share the same serial queue as tool calls.
 */

import { guard, scanToolDescriptions } from '@cerberus-ai/core';
import type { GuardResult, ToolPoisoningResult } from '@cerberus-ai/core';
import { extractToolResultText, isObject, toolErrorResult } from './jsonrpc.js';
import { log } from './log.js';
import { buildGuardSetup, type CatalogTool, type McpProxyPolicy } from './policy.js';

export interface ForwardedToolResult {
  raw: unknown;
  text: string;
}

export type ToolForwarder = (
  name: string,
  args: Record<string, unknown>,
  forwardParams?: Record<string, unknown>,
) => Promise<ForwardedToolResult>;

export interface CallDecision {
  blocked: boolean;
  result: unknown;
}

interface HistoryEntry {
  tool: string;
  args: Record<string, unknown>;
  resultText: string;
}

export class SessionInspector {
  private readonly catalog = new Map<string, CatalogTool>();
  private readonly history: HistoryEntry[] = [];
  private guarded: GuardResult | null = null;
  private replaying = false;
  private replayText = '';
  private lastRaw: unknown = undefined;
  private chain: Promise<unknown> = Promise.resolve();
  private pendingForwardParams: Record<string, unknown> | undefined;
  lastScan: readonly ToolPoisoningResult[] = [];

  constructor(
    private readonly policy: McpProxyPolicy,
    private readonly forwardTool: ToolForwarder,
  ) {}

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
    for (const tool of catalog) this.catalog.set(tool.name, tool);
    const scan = scanToolDescriptions(
      catalog.map((tool) => ({
        name: tool.name,
        description: tool.description ?? '',
        ...(tool.parameters ? { parameters: tool.parameters } : {}),
      })),
    );
    this.lastScan = scan;
    const flagged = scan.filter((row) => row.poisoned);
    if (flagged.length === 0) {
      log(`tools/list scan: ${scan.length} tool(s), none flagged`);
    } else {
      log(`tools/list scan: ${flagged.length} poisoned tool(s) flagged`);
      for (const row of flagged) {
        log(`  flagged ${row.toolName} (${row.severity}): ${row.patternsFound.join(', ')}`);
      }
    }
    try {
      await this.rebuildGuardNow();
    } catch (err) {
      log(`tools/list guard rebuild failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    return scan;
  }

  private async handleToolCallSerial(
    name: string,
    args: Record<string, unknown>,
    forwardParams?: Record<string, unknown>,
  ): Promise<CallDecision> {
    try {
      if (!this.catalog.has(name)) {
        this.catalog.set(name, { name });
        await this.rebuildGuardNow();
      } else if (!this.guarded) {
        await this.rebuildGuardNow();
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      log(`fail closed: guard rebuild failed for ${name}: ${message}`);
      return {
        blocked: true,
        result: toolErrorResult(`[Cerberus] Tool call blocked before execution — guard unavailable`),
      };
    }

    const executor = this.guarded?.executors[name];
    if (!executor) {
      log(`fail closed: no guarded executor for ${name}`);
      return {
        blocked: true,
        result: toolErrorResult(`[Cerberus] Tool call blocked before execution — no guarded executor`),
      };
    }

    this.lastRaw = undefined;
    this.pendingForwardParams = forwardParams;
    try {
      const returned = await executor(args);
      const outcome = this.guarded?.getLastOutcome();
      if (outcome?.blocked) {
        log(
          `blocked tools/call ${name} before forward=${outcome.executorRan === false} score=${outcome.score} phase=${outcome.phase}`,
        );
        return { blocked: true, result: toolErrorResult(returned) };
      }

      const raw = this.lastRaw ?? {
        content: [{ type: 'text', text: returned }],
      };
      this.history.push({ tool: name, args, resultText: extractToolResultText(raw) });
      return { blocked: false, result: raw };
    } finally {
      this.pendingForwardParams = undefined;
    }
  }

  private async rebuildGuardNow(): Promise<void> {
    this.guarded?.destroy();
    this.guarded = null;
    const tools = [...this.catalog.values()];
    if (tools.length === 0) {
      return;
    }

    const setup = buildGuardSetup(tools, this.policy);
    const executors: Record<string, (args: Record<string, unknown>) => Promise<string>> = {};
    for (const tool of tools) {
      executors[tool.name] = (args) => this.runExecutor(tool.name, args);
    }

    try {
      this.guarded = guard(executors, setup.config, setup.outboundTools);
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
