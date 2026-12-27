/**
 * Persist owner-approved MCP server bindings and tool fingerprints.
 *
 * A self-reported server name is not identity. Approval is bound to the
 * operator-configured connection target plus the presented tool hashes.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';

export interface ApprovedCatalog {
  connectionId: string;
  serverName: string;
  serverVersion: string;
  tools: Record<string, string>;
  approvedAt: number;
}

interface StoreFile {
  catalogs: Record<string, ApprovedCatalog>;
}

export function defaultCatalogStorePath(): string {
  if (process.env.CERBERUS_CATALOG_STORE) return resolve(process.env.CERBERUS_CATALOG_STORE);
  return resolve(homedir(), '.cerberus', 'mcp-proxy-catalogs.json');
}

export function connectionIdFromEnv(): string {
  if (process.env.CERBERUS_CONNECTION_ID) return process.env.CERBERUS_CONNECTION_ID;
  return 'default-connection';
}

export function catalogKey(connectionId: string, serverName: string, serverVersion: string): string {
  return createHash('sha256').update(`${connectionId}\n${serverName}\n${serverVersion}`).digest('hex');
}

function readStore(path: string): StoreFile {
  if (!existsSync(path)) return { catalogs: {} };
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown;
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

export function loadApprovedCatalog(
  connectionId: string,
  serverName: string,
  serverVersion: string,
  path = defaultCatalogStorePath(),
): ApprovedCatalog | undefined {
  const store = readStore(path);
  return store.catalogs[catalogKey(connectionId, serverName, serverVersion)];
}

export function saveApprovedCatalog(entry: ApprovedCatalog, path = defaultCatalogStorePath()): void {
  const store = readStore(path);
  store.catalogs[catalogKey(entry.connectionId, entry.serverName, entry.serverVersion)] = entry;
  writeStore(path, store);
}

export function fingerprintsMatch(
  approved: ApprovedCatalog | undefined,
  presented: Record<string, string>,
): boolean {
  if (!approved) return false;
  const approvedNames = Object.keys(approved.tools).sort();
  const presentedNames = Object.keys(presented).sort();
  if (approvedNames.length !== presentedNames.length) return false;
  return approvedNames.every((name, index) => name === presentedNames[index] && approved.tools[name] === presented[name]);
}

export function ownerApprovalRequested(): boolean {
  return process.env.CERBERUS_APPROVE_CATALOG === '1';
}
