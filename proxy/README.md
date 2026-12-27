# cerberus-mcp-proxy

Inline MCP proxy for stdio and Streamable HTTP. It sits between an MCP client and an MCP server and decides every request with the Cerberus 4.0 pre-execution engine **before** the upstream server runs.

Built on [`@cerberus-ai/core`](https://www.npmjs.com/package/@cerberus-ai/core) 4.0.0. That package is not on npm yet. Test against cerberus-core commit `04f60e00e25f2d3a6337f952f42c73b3896f14ee`. After 4.0.0 is published, keep the `4.0.0` pin and install from npm.

Cerberus stays runtime-only. This proxy does not add operating-system process protection.

## Run

stdio:

```bash
npx @cerberus-ai/mcp-proxy -- node path/to/server.js
```

Streamable HTTP:

```bash
npx @cerberus-ai/mcp-proxy --listen 4100 --upstream https://server/mcp
```

Keep upstream credentials in the proxy environment:

```bash
export CERBERUS_UPSTREAM_AUTHORIZATION='Bearer …'
export CERBERUS_UPSTREAM_API_KEY='…'
```

The agent never receives those values. Point the MCP client at this proxy. A client that still talks to the upstream server directly is unprotected.

## What is enforced

- MCP server identity is verified at `initialize`. A pinned `expectedServerId` must match.
- `tools/list` definitions are hashed and scanned. A later schema change fails closed until the catalog is verified again.
- Unknown tools, poisoned tools, and undeclared arguments are rejected.
- `tools/call`, `resources/read`, `resources/subscribe`, and `prompts/get` go through `guardMultiAgent()` before forwarding.
- Unknown MCP methods fail closed.
- Hard limits on calls, spend, and sub-agents are shared across sessions and sub-agents and persist in `CERBERUS_LIMIT_STORE` or `~/.cerberus/mcp-proxy-limits.json`. Agents cannot reset them or spoof identity.
- If Cerberus cannot decide, the call is blocked.

## Policy

Optional `cerberus.mcp.yml` (or `--policy`, `CERBERUS_MCP_POLICY`). See `cerberus.mcp.yml.example`.

Without a file, recognized tool names are confirmed from advisory inference so ordinary reads and authorized sends can proceed. Unclassified tools are held. Set `authorizedDestinations` before outbound work.

## Switch to the published core package

1. Wait until `npm view @cerberus-ai/core@4.0.0 version` prints `4.0.0`.
2. Keep `"@cerberus-ai/core": "4.0.0"` in `proxy/package.json`.
3. Run `npm install` in `proxy/`. No `file:` dependency is required.
4. CI can stop cloning the core commit once that published version exists.

## Develop

```bash
# until 4.0.0 is published
git clone https://github.com/Odingard/cerberus-core.git /tmp/cerberus-core
cd /tmp/cerberus-core && git checkout 04f60e00e25f2d3a6337f952f42c73b3896f14ee && npm ci && npm run build
cd - && cd proxy
CERBERUS_CORE_DIR=/tmp/cerberus-core node scripts/install-ci-deps.mjs
npm test
npm run pack:check
```

Requires Node 20.11 or newer.
