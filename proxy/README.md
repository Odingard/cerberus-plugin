# cerberus-mcp-proxy

Inline MCP proxy for stdio and Streamable HTTP. It sits between an MCP client and an MCP server, scans `tools/list` descriptions, and blocks Lethal Trifecta exfiltration **before** forwarding `tools/call`.

Built on [`@cerberus-ai/core`](https://www.npmjs.com/package/@cerberus-ai/core). The blocking defaults this proxy relies on (`alertMode: interrupt`, unlabeled non-outbound tools treated as untrusted for L2) shipped in cerberus-core 3.2.0. npm still serves 3.1.2, so install and test against the current [Odingard/cerberus-core](https://github.com/Odingard/cerberus-core) main source until 3.2.0 is published.

## Run

stdio:

```bash
npx @cerberus-ai/mcp-proxy -- node path/to/server.js
```

Streamable HTTP:

```bash
npx @cerberus-ai/mcp-proxy --listen 4100 --upstream https://server/mcp
```

Older HTTP+SSE servers are detected when Streamable HTTP initialize fails, and the proxy also serves `/sse` plus `/message` for legacy clients.

Client config:

```json
{
  "mcpServers": {
    "guarded": {
      "command": "npx",
      "args": ["-y", "@cerberus-ai/mcp-proxy", "--", "<original command>", "<original args>"]
    }
  }
}
```

## What is inspected

- Every JSON-RPC frame is forwarded unchanged except `tools/list` and `tools/call`.
- `tools/list` responses are scanned with `scanToolDescriptions`. Findings go to stderr. The catalog returned to the client is the upstream catalog.
- `tools/call` is mapped onto a Cerberus `guard()` session. After a result returns, text parts (including resource text) feed session state. Images are ignored for inspection.
- When the verdict is `interrupt`, the proxy returns an MCP tool error (`isError: true`) and does not forward the call.
- Notifications, batches, server-initiated requests, and progress frames pass through. Streaming results are inspected when the call completes.
- stdout carries protocol frames. Logs go to stderr.
- If the upstream child exits, the proxy exits with the same code.

## Policy

Optional `cerberus.mcp.yml` (or `--policy`, `CERBERUS_MCP_POLICY`):

```yaml
alertMode: interrupt
threshold: 3
unknownToolPolicy: untrusted
authorizedDestinations:
  - example.com
tools:
  readDatabase:
    trustLevel: trusted
  fetchPage:
    trustLevel: untrusted
  sendEmail:
    outbound: true
```

Without a file, name heuristics label obvious data sources, fetches, and outbound channels. Remaining unlabeled non-outbound tools follow the 3.2.0 default and arm L2. L1 still fires only for tools marked `trusted`.

## Develop

```bash
# Until npm publishes 3.2.0, install the local core build without rewriting package.json:
git clone https://github.com/Odingard/cerberus-core /tmp/cerberus-core
cd /tmp/cerberus-core && npm ci && npm run build
cd proxy
CERBERUS_CORE_DIR=/tmp/cerberus-core node scripts/install-ci-deps.mjs
npm test
npm run pack:check
```

Requires Node 20.11 or newer.
