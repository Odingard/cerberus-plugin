# Cerberus Agent Plugin

Cerberus brings runtime security to AI agent tool execution. This plugin puts Cerberus inside your coding agent, so you can check tool calls for the Lethal Trifecta, scan MCP tool descriptions, and generate a starter Cerberus config without leaving the chat.

Built on [`@cerberus-ai/core`](https://www.npmjs.com/package/@cerberus-ai/core) 4.0.0 (MIT) from [github.com/Odingard/cerberus-core](https://github.com/Odingard/cerberus-core) commit `f36d15e72a84591c05b4f32bae85315e2c3a132d`. 4.0.0 is not on npm yet. After it is published, keep the `4.0.0` pin and install from npm. Python users: [`cerberus-ai`](https://pypi.org/project/cerberus-ai/).

## What it includes

| Part | What it does |
|---|---|
| `cerberus_assess_session` | Replays a session of tool calls, plus an optional proposed next call, through a real Cerberus `guard()` and returns the verdict for each turn: L1/L2/L3/L4 vector, score, action, blocked, executorRan, phase and signals. |
| `cerberus_scan_tool_descriptions` | Scans MCP tool descriptions for poisoning patterns with `scanToolDescriptions`. |
| `cerberus_generate_config` | Builds a starter config and snippet for `guard`, LangChain (`guardLangChain`), Vercel AI SDK (`guardVercelAI`) or OpenAI Agents SDK (`createCerberusGuardrail`). |
| `cerberus_run_attack_demo` | Replays a Lethal Trifecta attack that Cerberus blocks, and a benign session that passes. |
| Skill `cerberus-quickstart` | Adds Cerberus to a project. |
| Skill `cerberus-explain-verdict` | Explains a verdict in plain language. |
| Skill `cerberus-attack-replay-demo` | Runs and explains the demo. |
| Skill `cerberus-analyze-session` | Turns a session transcript into an assessment. |
| `proxy/` (`@cerberus-ai/mcp-proxy`) | Inline MCP proxy for stdio and Streamable HTTP. Scans `tools/list` and blocks trifecta `tools/call` before forwarding. See `proxy/README.md`. |

## Layout

```
cerberus-plugin/
├── plugin.json          Agent Plugins manifest
├── mcp.json             stdio MCP server definition
├── server/
│   ├── cerberus-mcp.bundle.mjs  MCP server with @cerberus-ai/core 4.0.0 bundled in
│   └── cerberus-mcp.mjs         server source
├── proxy/               inline MCP proxy (stdio + Streamable HTTP)
├── smithery.yaml        Smithery stdio start command
├── server.json          Official MCP Registry metadata
├── server.mcp-proxy.json  Registry metadata for the inline proxy
├── LICENSE              MIT
├── THIRD_PARTY_LICENSES.md  licenses of the bundled packages
├── assets/logo.png      square Cerberus logo
├── skills/
│   ├── cerberus-quickstart/SKILL.md
│   ├── cerberus-explain-verdict/SKILL.md
│   ├── cerberus-attack-replay-demo/SKILL.md
│   └── cerberus-analyze-session/SKILL.md
```

## Install

1. Clone this repository: `git clone https://github.com/Odingard/cerberus-plugin`. No `npm install` is needed, because Cerberus is bundled into `server/cerberus-mcp.bundle.mjs`.
2. Make sure Node 20.11 or newer is installed.
3. Add the plugin to your agent client, or point the client's MCP config at `node <plugin folder>/server/cerberus-mcp.bundle.mjs`.

Requires Node 20.11 or newer. All checks run locally.

## Inline MCP proxy

Wrap any MCP server so Cerberus inspects tool calls before they run:

```bash
npx @cerberus-ai/mcp-proxy -- node path/to/server.js
```

The proxy package is `@cerberus-ai/mcp-proxy`. It depends on `@cerberus-ai/core` 4.0.0. Until that version is published, CI and local tests install core from commit `f36d15e72a84591c05b4f32bae85315e2c3a132d`. After `@cerberus-ai/core@4.0.0` is on npm, leave the pin unchanged and install from npm. Publishing a GitHub Release tagged `mcp-proxy-v<proxy version>` publishes the proxy to npm only when `NPM_TOKEN` is set and core 4.0.0 is published. Other tags do not publish the proxy. Manual `workflow_dispatch` publish is unchanged. The proxy routes every MCP request through Cerberus, verifies server identity and tool definitions, rejects unknown tools and undeclared arguments, keeps upstream credentials in the proxy, and enforces shared persistent limits. Direct connections to an upstream MCP server are unprotected.

## Try it

Ask your agent:

- "Run the Cerberus attack demo and explain what happened."
- "Scan these MCP tool descriptions with Cerberus."
- "Generate a Cerberus config for my LangChain agent with tools readDatabase, fetchWebPage and sendReport."
- "Here is my agent session log. Would Cerberus have blocked anything?"

## Format notes

- `plugin.json` and `mcp.json` follow the Agent Plugins 1.0.0 schemas referenced by the Cursor plugin docs.
- `mcp.json` uses `command: "node"` with the plugin-relative argument `./server/cerberus-mcp.bundle.mjs` and no `cwd`. The Agent Plugins spec sets the default `cwd` to the plugin root. If a client starts the server from another folder, the argument can be changed to `${CURSOR_PLUGIN_ROOT}/server/cerberus-mcp.bundle.mjs`, which Grok Build expands.
- The MCP server speaks newline-delimited JSON-RPC over stdio and moves library console output to stderr.

## Glama listing

[![Odingard/cerberus-plugin MCP server](https://glama.ai/mcp/servers/Odingard/cerberus-plugin/badges/score.svg)](https://glama.ai/mcp/servers/Odingard/cerberus-plugin)

The Cerberus MCP server is listed on [Glama](https://glama.ai/mcp/servers/Odingard/cerberus-plugin). On the listing page you can browse the server's tools, check its quality score, and try the server online with [MCP Inspector](https://glama.ai/mcp/inspector) before you install it.

## License

MIT, same as Cerberus core.

## Community

Questions, setup help, and discussion with other Cerberus users: join the [Odingard Security Discord](https://discord.gg/nRV9pp94Q8).
