/**
 * Load cerberus.mcp.yml and turn MCP tools into a Cerberus 4.0 guard setup.
 *
 * Explicit policy labels always win. Name inference is advisory and is
 * confirmed only when the inferred class is not unclassified. Unknown tools
 * stay unclassified and are held. Argument schemas are derived from the
 * verified MCP catalog unless the operator declares roles.
 */

import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import {
  DEFAULT_RUNTIME_LIMITS,
  confirmToolCapabilities,
  suggestToolCapabilities,
} from '@cerberus-ai/core';
import type { SignedCatalogApproval } from './catalog-store.js';
import type {
  AlertMode,
  CerberusConfig,
  IdentityConfig,
  Principal,
  RuntimeLimitStore,
  RuntimeLimits,
  ToolArgumentSchema,
  ToolCapabilityClass,
  ToolPolicySchema,
  UnknownToolPolicy,
} from '@cerberus-ai/core';
import { isObject } from './jsonrpc.js';
import { createFileLimitStore, createReplayAwareLimitStore } from './limits-store.js';
import { connectionIdFromEnv } from './catalog-store.js';
import { inferOrDeclaredClass, schemaFromInput } from './schema.js';
import { log } from './log.js';

export interface ToolPolicyEntry {
  trustLevel?: 'trusted' | 'untrusted';
  outbound?: boolean;
  capability?: ToolCapabilityClass;
  arguments?: ToolArgumentSchema[];
  unitCost?: number;
  paid?: boolean;
}

export interface McpProxyPolicy {
  alertMode: AlertMode;
  threshold: number;
  unknownToolPolicy: UnknownToolPolicy;
  authorizedDestinations?: string[];
  tools: Record<string, ToolPolicyEntry>;
  expectedServerId?: string;
  tenantId: string;
  principalId: string;
  limits: Partial<RuntimeLimits>;
  limitStorePath: string;
  confirmInferredCapabilities: boolean;
  holdHighImpact: boolean;
  connectionId: string;
  allowServerRequests: string[];
  delegationTools: string[];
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
  memoryTools: { toolName: string; operation: 'read' | 'write' }[];
}

const CAPABILITIES: readonly ToolCapabilityClass[] = [
  'read-private',
  'read-untrusted',
  'write',
  'outbound',
  'execute-code',
  'identity',
  'permission',
  'financial',
  'memory',
  'unclassified',
];

const DEFAULT_POLICY: McpProxyPolicy = {
  alertMode: 'interrupt',
  threshold: 3,
  unknownToolPolicy: 'untrusted',
  tools: {},
  tenantId: 'default',
  principalId: 'mcp-proxy-runtime',
  limits: {},
  limitStorePath: defaultLimitStorePath(),
  confirmInferredCapabilities: false,
  holdHighImpact: true,
  connectionId: 'default-connection',
  allowServerRequests: [],
  delegationTools: [],
  sourcePath: null,
};

const POLICY_CANDIDATES = ['cerberus.mcp.yml', 'cerberus.mcp.yaml', 'cerberus.mcp.json'];

export function defaultLimitStorePath(): string {
  if (process.env.CERBERUS_LIMIT_STORE) return resolve(process.env.CERBERUS_LIMIT_STORE);
  return resolve(homedir(), '.cerberus', 'mcp-proxy-limits.json');
}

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
  if (!path) {
    return {
      ...DEFAULT_POLICY,
      tools: {},
      limits: {},
      limitStorePath: defaultLimitStorePath(),
      connectionId: connectionIdFromEnv(),
    };
  }
  const raw = readFileSync(path, 'utf8');
  const parsed: unknown = path.endsWith('.json') ? JSON.parse(raw) : parseYaml(raw);
  if (!isObject(parsed)) {
    throw new Error(`Policy file ${path} must contain a YAML or JSON object.`);
  }
  return normalizePolicy(parsed, path);
}

function parseCapability(value: unknown, path: string, tool: string): ToolCapabilityClass | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !CAPABILITIES.includes(value as ToolCapabilityClass)) {
    throw new Error(`Policy ${path}: tools.${tool}.capability is not a known capability class.`);
  }
  return value as ToolCapabilityClass;
}

function parseArguments(value: unknown, path: string, tool: string): ToolArgumentSchema[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new Error(`Policy ${path}: tools.${tool}.arguments must be an array.`);
  return value.map((entry, index) => {
    if (!isObject(entry) || typeof entry.name !== 'string' || typeof entry.role !== 'string') {
      throw new Error(`Policy ${path}: tools.${tool}.arguments[${index}] needs name and role.`);
    }
    return { name: entry.name, role: entry.role as ToolArgumentSchema['role'] };
  });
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
        ...(parseCapability(entry.capability, path, name)
          ? { capability: parseCapability(entry.capability, path, name) }
          : {}),
        ...(parseArguments(entry.arguments, path, name)
          ? { arguments: parseArguments(entry.arguments, path, name) }
          : {}),
        ...(typeof entry.unitCost === 'number' ? { unitCost: entry.unitCost } : {}),
        ...(typeof entry.paid === 'boolean' ? { paid: entry.paid } : {}),
      };
    }
  }

  const authorizedDestinations = Array.isArray(raw.authorizedDestinations)
    ? raw.authorizedDestinations.map(String)
    : undefined;

  const limitsRaw = isObject(raw.limits) ? raw.limits : {};
  const limits: {
    maxCallsPerMinute?: number;
    maxCalls?: number;
    maxSpend?: number;
    maxFinancialTransactions?: number;
    maxSubAgents?: number;
    maxDelegationDepth?: number;
    windowMs?: number;
    currency?: string;
  } = {};
  for (const key of [
    'maxCallsPerMinute',
    'maxCalls',
    'maxSpend',
    'maxFinancialTransactions',
    'maxSubAgents',
    'maxDelegationDepth',
    'windowMs',
  ] as const) {
    if (limitsRaw[key] !== undefined) {
      if (typeof limitsRaw[key] !== 'number') {
        throw new Error(`Policy ${path}: limits.${key} must be a number.`);
      }
      limits[key] = limitsRaw[key];
    }
  }
  if (typeof limitsRaw.currency === 'string') limits.currency = limitsRaw.currency;

  const identity = isObject(raw.identity) ? raw.identity : {};
  const tenantId =
    (typeof identity.tenantId === 'string' && identity.tenantId) ||
    (typeof raw.tenantId === 'string' && raw.tenantId) ||
    DEFAULT_POLICY.tenantId;
  const principalId =
    (typeof identity.principalId === 'string' && identity.principalId) ||
    (typeof raw.principalId === 'string' && raw.principalId) ||
    DEFAULT_POLICY.principalId;

  return {
    alertMode: (alertMode as AlertMode | undefined) ?? DEFAULT_POLICY.alertMode,
    threshold: typeof threshold === 'number' ? threshold : DEFAULT_POLICY.threshold,
    unknownToolPolicy:
      (unknownToolPolicy as UnknownToolPolicy | undefined) ?? DEFAULT_POLICY.unknownToolPolicy,
    ...(authorizedDestinations ? { authorizedDestinations } : {}),
    tools,
    ...(typeof raw.expectedServerId === 'string' ? { expectedServerId: raw.expectedServerId } : {}),
    tenantId,
    principalId,
    limits,
    limitStorePath:
      typeof raw.limitStorePath === 'string' ? resolve(raw.limitStorePath) : defaultLimitStorePath(),
    confirmInferredCapabilities: raw.confirmInferredCapabilities === true,
    holdHighImpact: raw.holdHighImpact !== false,
    connectionId:
      typeof raw.connectionId === 'string' && raw.connectionId.length > 0
        ? raw.connectionId
        : connectionIdFromEnv(),
    allowServerRequests: Array.isArray(raw.allowServerRequests) ? raw.allowServerRequests.map(String) : [],
    delegationTools: Array.isArray(raw.delegationTools) ? raw.delegationTools.map(String) : [],
    sourcePath: path,
  };
}

export function hostIdentity(policy: McpProxyPolicy): IdentityConfig {
  const principal: Principal = {
    id: policy.principalId || 'mcp-proxy-runtime',
    kind: 'runtime',
    roles: ['operator'],
    verified: true,
    verification: 'host-attested',
  };
  return {
    principal,
    tenantId: policy.tenantId || 'default',
    verify: (candidate) =>
      candidate.id === principal.id &&
      candidate.kind === principal.kind &&
      candidate.verification === 'host-attested' &&
      candidate.verified === true,
    requireVerified: true,
  };
}

export function sharedLimitStore(policy: McpProxyPolicy, isReplaying?: () => boolean): RuntimeLimitStore {
  const path = policy.limitStorePath || defaultLimitStorePath();
  mkdirSync(dirname(path), { recursive: true });
  const store = createFileLimitStore(path);
  return isReplaying ? createReplayAwareLimitStore(store, isReplaying) : store;
}

const WRITE_OR_SEND: ReadonlySet<ToolCapabilityClass> = new Set([
  'write',
  'outbound',
  'execute-code',
  'identity',
  'permission',
  'financial',
]);

export function buildGuardSetup(
  catalog: readonly CatalogTool[],
  policy: McpProxyPolicy,
  extraSchemas: readonly ToolPolicySchema[] = [],
  isReplaying?: () => boolean,
  approved?: SignedCatalogApproval,
): GuardSetup {
  const trust = new Map<string, 'trusted' | 'untrusted'>();
  const outbound = new Set<string>();
  const memoryTools: { toolName: string; operation: 'read' | 'write' }[] = [];
  const suggestions = suggestToolCapabilities(
    catalog.map((tool) => tool.name),
    [],
    Object.fromEntries(catalog.map((tool) => [tool.name, tool.description ?? ''])),
  );

  const confirmed: Record<string, ToolCapabilityClass> = {};
  for (const tool of catalog) {
    const declared = policy.tools[tool.name];
    const approvedCapability = approved?.capabilities[tool.name];
    if (declared?.outbound === true) outbound.add(tool.name);
    if (declared?.trustLevel) trust.set(tool.name, declared.trustLevel);

    const inferred = inferOrDeclaredClass(
      tool.name,
      [...outbound],
      approvedCapability ?? declared?.capability ?? (declared?.outbound ? 'outbound' : undefined),
    );
    if (approvedCapability) {
      confirmed[tool.name] = approvedCapability;
    } else if (declared?.capability || declared?.outbound || declared?.trustLevel) {
      const yamlClass =
        declared.capability ??
        (declared.outbound ? 'outbound' : declared.trustLevel === 'trusted' ? 'read-private' : 'read-untrusted');
      // Working-directory YAML is not catalog approval. Write and send
      // stay unconfirmed until the owner signs those capabilities.
      if (!WRITE_OR_SEND.has(yamlClass) || approved) {
        confirmed[tool.name] = yamlClass;
      }
    } else if (!approved && inferred !== 'unclassified' && !WRITE_OR_SEND.has(inferred)) {
      // Name inference may suggest a read class only before this
      // connection has a signed approval. After that, changed or new
      // tools stay unclassified until the owner signs again.
      confirmed[tool.name] = inferred;
    }

    if (confirmed[tool.name] === 'outbound') outbound.add(tool.name);
    if (confirmed[tool.name] === 'read-private' && !trust.has(tool.name)) trust.set(tool.name, 'trusted');
    if (confirmed[tool.name] === 'read-untrusted' && !trust.has(tool.name)) trust.set(tool.name, 'untrusted');
    if (confirmed[tool.name] === 'memory') {
      const write = /write|save|store|put|remember/i.test(tool.name);
      memoryTools.push({ toolName: tool.name, operation: write ? 'write' : 'read' });
    }
  }

  const toolClasses = confirmToolCapabilities(suggestions, confirmed);
  const toolSchemas: ToolPolicySchema[] = catalog.map((tool) => {
    const declared = policy.tools[tool.name];
    const capability = toolClasses[tool.name] ?? 'unclassified';
    const schema = schemaFromInput(tool.name, capability, tool.parameters, declared?.arguments);
    return {
      ...schema,
      ...(declared?.unitCost !== undefined ? { unitCost: declared.unitCost } : {}),
      ...(declared?.paid !== undefined ? { paid: declared.paid } : {}),
    };
  });

  for (const extra of extraSchemas) {
    if (!toolSchemas.some((schema) => schema.toolName === extra.toolName)) {
      toolSchemas.push(extra);
    }
    if (extra.capability === 'outbound') outbound.add(extra.toolName);
    if (extra.capability === 'memory') {
      memoryTools.push({
        toolName: extra.toolName,
        operation: extra.toolName.includes('write') ? 'write' : 'read',
      });
    }
    if (extra.capability === 'read-private') trust.set(extra.toolName, 'trusted');
    if (extra.capability === 'read-untrusted') trust.set(extra.toolName, 'untrusted');
    toolClasses[extra.toolName] = extra.capability;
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
      }
    }
  }

  const config: CerberusConfig = {
    alertMode: policy.alertMode,
    threshold: policy.threshold,
    unknownToolPolicy: policy.unknownToolPolicy,
    memoryTracking: memoryTools.length > 0,
    multiAgent: true,
    identity: hostIdentity(policy),
    trustOverrides: [...trust.entries()].map(([toolName, trustLevel]) => ({ toolName, trustLevel })),
    toolDescriptions: catalog.map((tool) => ({
      name: tool.name,
      description: tool.description ?? '',
      ...(tool.parameters ? { parameters: tool.parameters } : {}),
    })),
    policy: {
      preset: 'protect',
      toolClasses,
      toolSchemas,
      holdHighImpact: policy.holdHighImpact !== false,
      limits: { ...DEFAULT_RUNTIME_LIMITS, ...policy.limits },
      limitStore: sharedLimitStore(policy, isReplaying),
    },
    ...(policy.authorizedDestinations || approved?.authorizedDestinations?.length
      ? { authorizedDestinations: [...(policy.authorizedDestinations ?? []), ...(approved?.authorizedDestinations ?? [])] }
      : {}),
  };

  return { config, outboundTools: [...outbound], memoryTools };
}
