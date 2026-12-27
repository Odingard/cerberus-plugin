# cerberus-mcp-proxy

Inline MCP proxy for stdio and Streamable HTTP. It sits between an MCP client and an MCP server and decides every request with the Cerberus 4.0 pre-execution engine **before** the upstream server runs.

Built on [`@cerberus-ai/core`](https://www.npmjs.com/package/@cerberus-ai/core) 4.0.0. That package is not on npm yet. Test against cerberus-core commit `f36d15e72a84591c05b4f32bae85315e2c3a132d`. After 4.0.0 is published, keep the `4.0.0` pin and install from npm.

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
- `tools/list` definitions are hashed and scanned. A later schema change fails closed until the owner signs a new approval.
- Write and send capabilities stay unconfirmed until that signed approval. A working-directory policy file is not approval.
- Unknown tools, poisoned tools, and undeclared arguments are rejected.
- `tools/call`, `resources/read`, `resources/subscribe`, and `prompts/get` go through `guardMultiAgent()` before forwarding.
- Unknown MCP methods fail closed.
- Hard limits on calls, spend, and sub-agents are shared across sessions and sub-agents and persist in `CERBERUS_LIMIT_STORE` or `~/.cerberus/mcp-proxy-limits.json`. Agents cannot reset them or spoof identity.
- If Cerberus cannot decide, the call is blocked.

## Owner approval

Create an owner key once:

```bash
cerberus-mcp-proxy owner-init
```

The proxy verifies approvals with `~/.cerberus/owner-ed25519.pub`. The private key stays in the owner approval command and is not loaded by the MCP proxy or passed to the agent through MCP.

Local standalone keys do not protect against an agent with full access to the same OS account. Prefer an external owner key, such as a Cerberus console signature imported with `cerberus-mcp-proxy approve --import`. Cerberus does not add system-level process protection.

After the proxy sees a catalog, approve it from a terminal or a local browser page:

```bash
cerberus-mcp-proxy approve
cerberus-mcp-proxy approve --browser
cerberus-mcp-proxy approve --import signed-approval.json
```

The approval screen shows fingerprint changes and suggested capabilities. The signed record stores those confirmed capabilities. Environment flags and unsigned files are ignored.

## Deployment requirements

Cerberus stays runtime-only. It does not add operating-system process protection.

- Keep `CERBERUS_LIMIT_STORE`, its HMAC key, and the owner private key outside any directory the agent can write.
- The proxy detects a missing, unsigned, or rolled-back limit file and fails closed. A process that can rewrite both the store and its key can still reset counters, so host permissions remain a deployment requirement.
- Point the MCP client at this proxy. Direct upstream access is unprotected.

## Policy

Optional `cerberus.mcp.yml` (or `--policy`, `CERBERUS_MCP_POLICY`). See `cerberus.mcp.yml.example`.

Without a file, reads can proceed from advisory name inference. Writes and sends stay held until the signed owner approval confirms their capabilities.

## Switch to the published core package

1. Wait until `npm view @cerberus-ai/core@4.0.0 version` prints `4.0.0`.
2. Keep `"@cerberus-ai/core": "4.0.0"` in `proxy/package.json`.
3. Run `npm install` in `proxy/`. No `file:` dependency is required.
4. CI can stop cloning the core commit once that published version exists.

## Develop

```bash
# until 4.0.0 is published
git clone https://github.com/Odingard/cerberus-core.git /tmp/cerberus-core
cd /tmp/cerberus-core && git checkout f36d15e72a84591c05b4f32bae85315e2c3a132d && npm ci && npm run build
cd - && cd proxy
CERBERUS_CORE_DIR=/tmp/cerberus-core node scripts/install-ci-deps.mjs
npm test
npm run pack:check
```

Requires Node 20.11 or newer.
