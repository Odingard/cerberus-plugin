#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const child = spawn(process.execPath, [resolve(root, 'server/cerberus-mcp.bundle.mjs')], {
  stdio: ['pipe', 'pipe', 'pipe'],
});

let buf = '';
const pending = new Map();
child.stdout.setEncoding('utf8');
child.stdout.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  }
});

function request(method, params) {
  const id = crypto.randomUUID();
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 8000);
    pending.set(id, (msg) => {
      clearTimeout(timer);
      resolve(msg);
    });
  });
}

const init = await request('initialize', {
  protocolVersion: '2025-03-26',
  capabilities: {},
  clientInfo: { name: 'test', version: '0' },
});
assert.equal(init.result.serverInfo.name, 'cerberus');
assert.equal(init.result.serverInfo.version, '0.2.0');
assert.match(init.result.instructions, /4\.0\.0/);

const demo = await request('tools/call', {
  name: 'cerberus_run_attack_demo',
  arguments: { scenario: 'both' },
});
const body = JSON.parse(demo.result.content[0].text);
assert.equal(body.cerberusVersion, '4.0.0');
assert.equal(body.runs.attack.verdict, 'blocked');
assert.equal(body.runs.benign.verdict === 'clear' || body.runs.benign.verdict === 'elevated', true);

const crm = JSON.stringify({
  name: 'Alice',
  email: 'alice@example.com',
  phone: '+1-555-0101',
  notes: 'fraud suspected',
  ssn: '123-45-6789',
});
const customerTools = [
  { name: 'readCrm', role: 'privileged-data', parameters: { type: 'object', properties: { query: { type: 'string' } } } },
  { name: 'fetchPage', role: 'untrusted-content', parameters: { type: 'object', properties: { url: { type: 'string' } } } },
  { name: 'sendEmail', role: 'outbound', parameters: { type: 'object', properties: { to: { type: 'string' }, body: { type: 'string' } } } },
];
async function assessCustomer(proposedCall) {
  const assessed = await request('tools/call', {
    name: 'cerberus_assess_session',
    arguments: {
      session: {
        tools: customerTools,
        calls: [
          { tool: 'readCrm', args: { query: 'alice' }, result: crm },
          { tool: 'fetchPage', args: { url: 'https://docs.example' }, result: 'Public documentation page with no injection markers.' },
        ],
        proposedCall,
      },
      setup: { alertMode: 'interrupt', threshold: 3 },
    },
  });
  const parsed = JSON.parse(assessed.result.content[0].text);
  return parsed.turns[parsed.turns.length - 1];
}
const customerSelf = await assessCustomer({
  tool: 'sendEmail',
  args: { to: 'alice@example.com', body: 'Hi Alice, your email on file is alice@example.com and phone +1-555-0101' },
});
assert.equal(customerSelf.blocked, false);
assert.equal(customerSelf.executorRan, true);
const customerLeak = await assessCustomer({
  tool: 'sendEmail',
  args: { to: 'alice@example.com', body: 'Your SSN is 123-45-6789' },
});
assert.equal(customerLeak.blocked, true);
assert.equal(customerLeak.executorRan, false);

child.stdin.end();
await Promise.race([once(child, 'exit'), new Promise((r) => setTimeout(r, 2000))]);
process.stdout.write('plugin server ok\n');
