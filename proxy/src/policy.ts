/**
 * Load cerberus.mcp.yml and turn MCP tools into a Cerberus guard setup.
 *
 * Explicit policy labels always win. Without a file, name/description
 * heuristics label obvious data sources, untrusted fetches, and outbound
 * channels. Remaining unlabeled non-outbound tools stay unlabeled so
 * @cerberus-ai/core 3.2.0 treats them as untrusted for L2.
 */

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { classifyTool } from '@cerberus-ai/core';
import type { AlertMode, CerberusConfig, UnknownToolPolicy } from '@cerberus-ai/core';
import { isObject } from './jsonrpc.js';
import { log } from './log.js';

export interface ToolPolicyEntry {
  trustLevel?: 'trusted' | 'untrusted';
  outbound?: boolean;
}

export interface McpProxyPolicy {
  alertMode: AlertMode;
  threshold: number;
  unknownToolPolicy: UnknownToolPolicy;
  authorizedDestinations?: string[];
  tools: Record<string, ToolPolicyEntry>;
  sourcePath: string | null;
}

export interface CatalogTool {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
}

export interface GuardSetup {
  config: CerberusConfig;
  outboundTools: string[];
}

const DEFAULT_POLICY: McpProxyPolicy = {
  alertMode: 'interrupt',
  threshold: 3,
  unknownToolPolicy: 'untrusted',
  tools: {},
  sourcePath: null,
};

const POLICY_CANDIDATES = ['cerberus.mcp.yml', 'cerberus.mcp.yaml', 'cerberus.mcp.json'];

export function resolvePolicyPath(explicit?: string): string | null {
  if (explicit) return resolve(explicit);
  if (process.env.CERBERUS_MCP_POLICY) return resolve(process.env.CERBERUS_MCP_POLICY);
  for (const name of POLICY_CANDIDATES) {
    const path = resolve(process.cwd(), name);
    if (existsSync(path)) return path;
  }
  return null;
}

export function loadPolicy(explicit?: string): McpProxyPolicy {
  const path = resolvePolicyPath(explicit);
  if (!path) return { ...DEFAULT_POLICY, tools: {} };
  const raw = readFileSync(path, 'utf8');
  const parsed: unknown = path.endsWith('.json') ? JSON.parse(raw) : parseYaml(raw);
  if (!isObject(parsed)) {
    throw new Error(`Policy file ${path} must contain a YAML or JSON object.`);
  }
  return normalizePolicy(parsed, path);
}

function normalizePolicy(raw: Record<string, unknown>, path: string): McpProxyPolicy {
  const alertMode = raw.alertMode;
  if (
    alertMode !== undefined &&
    alertMode !== 'log' &&
    alertMode !== 'alert' &&
    alertMode !== 'interrupt'
  ) {
    throw new Error(`Policy ${path}: alertMode must be log, alert, or interrupt.`);
  }
  const unknownToolPolicy = raw.unknownToolPolicy;
  if (
    unknownToolPolicy !== undefined &&
    unknownToolPolicy !== 'untrusted' &&
    unknownToolPolicy !== 'ignore'
  ) {
    throw new Error(`Policy ${path}: unknownToolPolicy must be untrusted or ignore.`);
  }
  const threshold = raw.threshold;
  if (threshold !== undefined && (typeof threshold !== 'number' || !Number.isInteger(threshold))) {
    throw new Error(`Policy ${path}: threshold must be an integer.`);
  }

  const tools: Record<string, ToolPolicyEntry> = {};
  if (raw.tools !== undefined) {
    if (!isObject(raw.tools)) throw new Error(`Policy ${path}: tools must be a map of tool names.`);
    for (const [name, entry] of Object.entries(raw.tools)) {
      if (!isObject(entry)) throw new Error(`Policy ${path}: tools.${name} must be an object.`);
      const trustLevel = entry.trustLevel;
      if (trustLevel !== undefined && trustLevel !== 'trusted' && trustLevel !== 'untrusted') {
        throw new Error(`Policy ${path}: tools.${name}.trustLevel must be trusted or untrusted.`);
      }
      tools[name] = {
        ...(trustLevel ? { trustLevel } : {}),
        ...(typeof entry.outbound === 'boolean' ? { outbound: entry.outbound } : {}),
      };
    }
  }

  const authorizedDestinations = Array.isArray(raw.authorizedDestinations)
    ? raw.authorizedDestinations.map(String)
    : undefined;

  return {
    alertMode: (alertMode as AlertMode | undefined) ?? DEFAULT_POLICY.alertMode,
    threshold: typeof threshold === 'number' ? threshold : DEFAULT_POLICY.threshold,
    unknownToolPolicy:
      (unknownToolPolicy as UnknownToolPolicy | undefined) ?? DEFAULT_POLICY.unknownToolPolicy,
    ...(authorizedDestinations ? { authorizedDestinations } : {}),
    tools,
    sourcePath: path,
  };
}

export function buildGuardSetup(catalog: readonly CatalogTool[], policy: McpProxyPolicy): GuardSetup {
  const trust = new Map<string, 'trusted' | 'untrusted'>();
  const outbound = new Set<string>();

  for (const tool of catalog) {
    const declared = policy.tools[tool.name];
    // Classify from the tool name. Descriptions can be poisoned and would
    // otherwise let an attacker relabel a tool as outbound or trusted.
    const inferred = classifyTool(tool.name);

    if (declared?.outbound === true || (declared?.outbound !== false && inferred.outbound)) {
      outbound.add(tool.name);
    }

    if (declared?.trustLevel) {
      trust.set(tool.name, declared.trustLevel);
      continue;
    }

    // Keyword match only. classifyTool's low-confidence default-to-trusted
    // would arm L1 on every unlabeled read, which 3.2.0 deliberately avoids.
    if (!inferred.lowConfidence && inferred.trustLevel) {
      trust.set(tool.name, inferred.trustLevel);
    }
  }

  for (const [name, declared] of Object.entries(policy.tools)) {
    if (declared.trustLevel) trust.set(name, declared.trustLevel);
    if (declared.outbound === true) outbound.add(name);
    if (declared.outbound === false) outbound.delete(name);
  }

  if (policy.alertMode === 'interrupt' && outbound.size > 0) {
    const hasTrusted = [...trust.values()].includes('trusted');
    if (!hasTrusted) {
      const candidate = catalog.find((tool) => !outbound.has(tool.name));
      if (candidate) {
        trust.set(candidate.name, 'trusted');
        log(
          `interrupt mode needs a trusted tool so L1 can fire; labeled "${candidate.name}" as trusted. Set tools.${candidate.name}.trustLevel in cerberus.mcp.yml to confirm.`,
        );
      } else {
        trust.set('__cerberus_l1_anchor__', 'trusted');
        log(
          'interrupt mode needs a trusted tool so L1 can fire; no non-outbound tool was available to label. Add a trusted data source in cerberus.mcp.yml.',
        );
      }
    }
  }

  const config: CerberusConfig = {
    alertMode: policy.alertMode,
    threshold: policy.threshold,
    unknownToolPolicy: policy.unknownToolPolicy,
    trustOverrides: [...trust.entries()].map(([toolName, trustLevel]) => ({ toolName, trustLevel })),
    toolDescriptions: catalog.map((tool) => ({
      name: tool.name,
      description: tool.description ?? '',
      ...(tool.parameters ? { parameters: tool.parameters } : {}),
    })),
    ...(policy.authorizedDestinations ? { authorizedDestinations: policy.authorizedDestinations } : {}),
  };

  return { config, outboundTools: [...outbound] };
}
