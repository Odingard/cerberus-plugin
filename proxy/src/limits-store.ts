/**
 * File-backed runtime limit store.
 *
 * Counters persist across proxy restarts and are shared by every session
 * in this process. consume() is serialized with an in-process mutex and a
 * lock file so concurrent callers cannot double-spend a budget. Agents
 * never receive a reset method.
 */

import {
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
  openSync,
  closeSync,
  unlinkSync,
  existsSync,
  statSync,
} from 'node:fs';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { dirname } from 'node:path';
import type {
  LimitConsumeRequest,
  LimitConsumeResult,
  LimitCounters,
  RuntimeLimitStore,
} from '@cerberus-ai/core';

interface LimitEvent {
  readonly at: number;
  readonly calls: number;
  readonly spend: number;
  readonly financialTransactions: number;
  readonly subAgents: number;
}

interface StoreFile {
  scopes: Record<string, LimitCounters>;
  mac?: string;
}

function pruneEvents(events: readonly LimitEvent[], now: number, windowMs: number): LimitEvent[] {
  const windowStart = now - windowMs;
  return events.filter((event) => event.at > windowStart);
}

function deny(counters: LimitCounters, reason: string): LimitConsumeResult {
  return { allowed: false, reason, counters: { events: [...counters.events] } };
}

/** Same rolling-window arithmetic as @cerberus-ai/core applyLimitConsume. */
export function applyLimitConsume(current: LimitCounters, request: LimitConsumeRequest): LimitConsumeResult {
  const events = pruneEvents(current.events ?? [], request.now, request.limits.windowMs);
  const totals = events.reduce(
    (acc, event) => ({
      calls: acc.calls + event.calls,
      spend: acc.spend + event.spend,
      financialTransactions: acc.financialTransactions + event.financialTransactions,
      subAgents: acc.subAgents + event.subAgents,
    }),
    { calls: 0, spend: 0, financialTransactions: 0, subAgents: 0 },
  );
  const minuteStart = request.now - 60_000;
  const recentCalls = events.filter((event) => event.at > minuteStart).reduce((count, event) => count + event.calls, 0);
  const nextCalls = totals.calls + (request.calls ?? 0);
  const nextSpend = totals.spend + (request.spend ?? 0);
  const nextFinancial = totals.financialTransactions + (request.financialTransactions ?? 0);
  const nextSubAgents = totals.subAgents + (request.subAgents ?? 0);
  const nextRate = recentCalls + (request.calls ?? 0);
  const active = { events };

  if ((request.calls ?? 0) > 0 && nextRate > request.limits.maxCallsPerMinute) {
    return deny(active, 'Call rate limit exceeded.');
  }
  if ((request.calls ?? 0) > 0 && nextCalls > request.limits.maxCalls) {
    return deny(active, 'Total call limit exceeded.');
  }
  if ((request.spend ?? 0) > 0 && nextSpend > request.limits.maxSpend) {
    return deny(active, 'Spending limit exceeded.');
  }
  if ((request.financialTransactions ?? 0) > 0 && nextFinancial > request.limits.maxFinancialTransactions) {
    return deny(active, 'Financial transaction limit exceeded.');
  }
  if ((request.subAgents ?? 0) > 0 && nextSubAgents > request.limits.maxSubAgents) {
    return deny(active, 'Sub-agent count limit exceeded.');
  }
  if (request.depth !== undefined && request.depth > request.limits.maxDelegationDepth) {
    return deny(active, 'Sub-agent recursion depth limit exceeded.');
  }

  return {
    allowed: true,
    counters: {
      events: [
        ...events,
        {
          at: request.now,
          calls: request.calls ?? 0,
          spend: request.spend ?? 0,
          financialTransactions: request.financialTransactions ?? 0,
          subAgents: request.subAgents ?? 0,
        },
      ],
    },
  };
}

function emptyFile(): StoreFile {
  return { scopes: {} };
}

function hmacKeyPath(path: string): string {
  return `${path}.hmac-key`;
}

function initializedPath(path: string): string {
  return `${path}.initialized`;
}

function loadHmacKey(path: string, create: boolean): Buffer {
  const keyPath = hmacKeyPath(path);
  if (existsSync(keyPath)) return readFileSync(keyPath);
  if (!create) {
    throw new Error(`Cerberus limit store key for ${path} is missing; failing closed.`);
  }
  mkdirSync(dirname(path), { recursive: true });
  const key = randomBytes(32);
  writeFileSync(keyPath, key, { mode: 0o600 });
  return key;
}

function macFor(path: string, scopes: Record<string, LimitCounters>, createKey: boolean): string {
  return createHmac('sha256', loadHmacKey(path, createKey)).update(JSON.stringify(scopes)).digest('hex');
}

function readStore(path: string): StoreFile {
  if (!existsSync(path)) {
    if (existsSync(initializedPath(path)) || existsSync(hmacKeyPath(path))) {
      throw new Error(`Cerberus limit store ${path} is missing after initialization; failing closed.`);
    }
    return emptyFile();
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  } catch {
    throw new Error(`Cerberus limit store ${path} is unreadable; failing closed.`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Cerberus limit store ${path} is not an object; failing closed.`);
  }
  const scopes = (parsed as StoreFile).scopes;
  if (!scopes || typeof scopes !== 'object' || Array.isArray(scopes)) {
    throw new Error(`Cerberus limit store ${path} is missing scopes; failing closed.`);
  }
  const mac = (parsed as StoreFile).mac;
  if (typeof mac !== 'string') {
    throw new Error(`Cerberus limit store ${path} is unsigned; failing closed.`);
  }
  const expected = macFor(path, scopes, false);
  const left = Buffer.from(mac, 'hex');
  const right = Buffer.from(expected, 'hex');
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new Error(`Cerberus limit store ${path} failed integrity check; failing closed.`);
  }
  return { scopes, mac };
}

function writeStore(path: string, data: StoreFile): void {
  mkdirSync(dirname(path), { recursive: true });
  const mac = macFor(path, data.scopes, true);
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify({ scopes: data.scopes, mac }), { mode: 0o600 });
  renameSync(tmp, path);
  writeFileSync(initializedPath(path), '1\n', { mode: 0o600 });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function pidIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function recoverStaleLock(lockPath: string): boolean {
  if (!existsSync(lockPath)) return false;
  try {
    const raw = readFileSync(lockPath, 'utf8').trim();
    const pid = Number(raw.split(/\s+/)[0]);
    if (pidIsAlive(pid)) return false;
    unlinkSync(lockPath);
    return true;
  } catch {
    try {
      const ageMs = Date.now() - statSync(lockPath).mtimeMs;
      if (ageMs > 15_000) {
        unlinkSync(lockPath);
        return true;
      }
    } catch {
      return false;
    }
    return false;
  }
}

async function withFileLock<T>(path: string, work: () => T): Promise<T> {
  const lockPath = `${path}.lock`;
  mkdirSync(dirname(path), { recursive: true });
  const started = Date.now();
  while (true) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(lockPath, `${process.pid} ${Date.now()}\n`);
        return work();
      } finally {
        closeSync(fd);
        try {
          unlinkSync(lockPath);
        } catch {
          // lock already released
        }
      }
    } catch (err) {
      const code = err && typeof err === 'object' && 'code' in err ? String(err.code) : '';
      if (code !== 'EEXIST') throw err;
      recoverStaleLock(lockPath);
      if (Date.now() - started > 5000) {
        throw new Error('Cerberus limit store lock timed out; failing closed.');
      }
      await sleep(10);
    }
  }
}

export function createFileLimitStore(path: string): RuntimeLimitStore {
  let tail: Promise<unknown> = Promise.resolve();
  const seen = new Map<string, number>();

  return {
    consume(request: LimitConsumeRequest): Promise<LimitConsumeResult> {
      const run = tail.then(() =>
        withFileLock(path, () => {
          const data = readStore(path);
          const current = data.scopes[request.scopeKey] ?? { events: [] };
          const previous = seen.get(request.scopeKey) ?? 0;
          if ((current.events?.length ?? 0) < previous) {
            throw new Error(`Cerberus limit store ${path} moved backwards; failing closed.`);
          }
          const result = applyLimitConsume(current, request);
          if (result.allowed) {
            data.scopes[request.scopeKey] = result.counters;
            writeStore(path, data);
            seen.set(request.scopeKey, result.counters.events.length);
          }
          return result;
        }),
      );
      tail = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },
  };
}

export function createReplayAwareLimitStore(
  inner: RuntimeLimitStore,
  isReplaying: () => boolean,
): RuntimeLimitStore {
  return {
    consume(request: LimitConsumeRequest) {
      if (isReplaying()) {
        return { allowed: true, counters: { events: [] } };
      }
      return inner.consume(request);
    },
  };
}
