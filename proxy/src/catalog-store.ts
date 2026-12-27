/**
 * Persist owner-signed MCP catalog approvals.
 *
 * Approvals are keyed by the stable connection. Server name, version, and
 * tool fingerprints are part of the signed payload and are compared on
 * every catalog observation.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { canonicalApprovalJson, type ToolCapabilityClass } from '@cerberus-ai/core';
import { createOwnerVerifier } from './owner-keys.js';
import { isObject } from './jsonrpc.js';

export interface CatalogToolSnapshot {
  hash: string;
  description?: string;
  parameters?: Record<string, unknown>;
}

export interface CatalogApprovalPayload {
  connectionId: string;
  serverName: string;
  serverVersion: string;
  tools: Record<string, string>;
  capabilities: Record<string, ToolCapabilityClass>;
  authorizedDestinations: string[];
  approvedAt: number;
  approverId: string;
  approverKind: 'human';
}

export interface SignedCatalogApproval extends CatalogApprovalPayload {
  signature: string;
  keyId: string;
}

export interface PendingCatalog {
  connectionId: string;
  serverName: string;
  serverVersion: string;
  previousServerName?: string;
  previousServerVersion?: string;
  tools: Record<string, CatalogToolSnapshot>;
  suggestedCapabilities: Record<string, ToolCapabilityClass>;
  previousTools?: Record<string, CatalogToolSnapshot>;
  changes: string[];
  createdAt: number;
}

interface StoreFile {
  catalogs: Record<string, SignedCatalogApproval>;
}

export function defaultCatalogStorePath(): string {
  if (process.env.CERBERUS_CATALOG_STORE) return resolve(process.env.CERBERUS_CATALOG_STORE);
  return resolve(homedir(), '.cerberus', 'mcp-proxy-catalogs.json');
}

export function defaultPendingCatalogPath(): string {
  if (process.env.CERBERUS_PENDING_CATALOG) return resolve(process.env.CERBERUS_PENDING_CATALOG);
  return resolve(homedir(), '.cerberus', 'mcp-proxy-pending.json');
}

export function connectionIdFromEnv(): string {
  if (process.env.CERBERUS_CONNECTION_ID) return process.env.CERBERUS_CONNECTION_ID;
  return 'default-connection';
}

export function catalogKey(connectionId: string): string {
  return createHash('sha256').update(connectionId).digest('hex');
}

export function approvalPayload(entry: CatalogApprovalPayload): string {
  return canonicalApprovalJson({
    connectionId: entry.connectionId,
    serverName: entry.serverName,
    serverVersion: entry.serverVersion,
    tools: entry.tools,
    capabilities: entry.capabilities,
    authorizedDestinations: entry.authorizedDestinations,
    approvedAt: entry.approvedAt,
    approverId: entry.approverId,
    approverKind: entry.approverKind,
  });
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

function readStore(path: string): StoreFile {
  if (!existsSync(path)) return { catalogs: {} };
  const parsed = readJson(path);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Cerberus catalog store ${path} is unreadable; failing closed.`);
  }
  const catalogs = (parsed as StoreFile).catalogs;
  if (!catalogs || typeof catalogs !== 'object' || Array.isArray(catalogs)) {
    throw new Error(`Cerberus catalog store ${path} is missing catalogs; failing closed.`);
  }
  return { catalogs };
}

function writeStore(path: string, data: StoreFile): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
  renameSync(tmp, path);
}

export function verifySignedApproval(entry: unknown): SignedCatalogApproval | undefined {
  if (!isObject(entry)) return undefined;
  if (entry.approverKind !== 'human' || typeof entry.approverId !== 'string' || entry.approverId.length === 0) {
    return undefined;
  }
  if (typeof entry.signature !== 'string' || typeof entry.connectionId !== 'string') return undefined;
  if (typeof entry.serverName !== 'string' || typeof entry.serverVersion !== 'string') return undefined;
  if (!isObject(entry.tools) || !isObject(entry.capabilities)) return undefined;
  const payload: CatalogApprovalPayload = {
    connectionId: entry.connectionId,
    serverName: entry.serverName,
    serverVersion: entry.serverVersion,
    tools: Object.fromEntries(Object.entries(entry.tools).map(([name, hash]) => [name, String(hash)])),
    capabilities: entry.capabilities as Record<string, ToolCapabilityClass>,
    authorizedDestinations: Array.isArray(entry.authorizedDestinations)
      ? entry.authorizedDestinations.map(String)
      : [],
    approvedAt: typeof entry.approvedAt === 'number' ? entry.approvedAt : 0,
    approverId: entry.approverId,
    approverKind: 'human',
  };
  const verifier = createOwnerVerifier();
  if (!verifier) return undefined;
  if (!verifier.verify(approvalPayload(payload), entry.signature)) return undefined;
  return {
    ...payload,
    signature: entry.signature,
    keyId: typeof entry.keyId === 'string' ? entry.keyId : verifier.keyId,
  };
}

export function loadApprovedCatalog(
  connectionId: string,
  path = defaultCatalogStorePath(),
): SignedCatalogApproval | undefined {
  const store = readStore(path);
  const direct = verifySignedApproval(store.catalogs[catalogKey(connectionId)]);
  if (direct) return direct;
  for (const entry of Object.values(store.catalogs)) {
    const verified = verifySignedApproval(entry);
    if (verified?.connectionId === connectionId) return verified;
  }
  return undefined;
}

export function saveSignedCatalog(entry: SignedCatalogApproval, path = defaultCatalogStorePath()): void {
  const verified = verifySignedApproval(entry);
  if (!verified) {
    throw new Error('Refusing to save an unsigned or unverifiable catalog approval.');
  }
  const store = readStore(path);
  store.catalogs[catalogKey(entry.connectionId)] = verified;
  writeStore(path, store);
}

export function writePendingCatalog(pending: PendingCatalog, path = defaultPendingCatalogPath()): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(pending, null, 2), { mode: 0o600 });
}

export function loadPendingCatalog(path = defaultPendingCatalogPath()): PendingCatalog | undefined {
  if (!existsSync(path)) return undefined;
  const parsed = readJson(path);
  if (!isObject(parsed) || typeof parsed.connectionId !== 'string' || !isObject(parsed.tools)) {
    return undefined;
  }
  return parsed as unknown as PendingCatalog;
}

export function fingerprintsMatch(
  approved: { tools: Record<string, string> } | undefined,
  presented: Record<string, string>,
): boolean {
  if (!approved) return false;
  const approvedNames = Object.keys(approved.tools).sort();
  const presentedNames = Object.keys(presented).sort();
  if (approvedNames.length !== presentedNames.length) return false;
  return approvedNames.every((name, index) => name === presentedNames[index] && approved.tools[name] === presented[name]);
}

export function catalogMatchesApproval(
  approved: SignedCatalogApproval | undefined,
  presented: { serverName: string; serverVersion: string; tools: Record<string, string> },
): boolean {
  if (!approved) return false;
  if (approved.serverName !== presented.serverName) return false;
  if (approved.serverVersion !== presented.serverVersion) return false;
  return fingerprintsMatch(approved, presented.tools);
}

export function changedToolNames(
  approved: { tools: Record<string, string> } | undefined,
  presented: Record<string, string>,
): string[] {
  if (!approved) return Object.keys(presented);
  const names = new Set([...Object.keys(approved.tools), ...Object.keys(presented)]);
  return [...names].filter((name) => approved.tools[name] !== presented[name]);
}

export function describeCatalogChanges(
  approved: SignedCatalogApproval | undefined,
  presented: {
    serverName: string;
    serverVersion: string;
    tools: Record<string, CatalogToolSnapshot>;
  },
): string[] {
  const changes: string[] = [];
  if (!approved) {
    changes.push('no signed approval exists for this connection');
    return changes;
  }
  if (approved.serverName !== presented.serverName) {
    changes.push(`server name changed from ${approved.serverName} to ${presented.serverName}`);
  }
  if (approved.serverVersion !== presented.serverVersion) {
    changes.push(`server version changed from ${approved.serverVersion} to ${presented.serverVersion}`);
  }
  const names = new Set([...Object.keys(approved.tools), ...Object.keys(presented.tools)]);
  for (const name of [...names].sort()) {
    const next = presented.tools[name];
    const previous = approved.tools[name];
    if (!previous && next) changes.push(`tool added: ${name}`);
    else if (previous && !next) changes.push(`tool removed: ${name}`);
    else if (previous && next && previous !== next.hash) changes.push(`tool changed: ${name}`);
  }
  return changes;
}
