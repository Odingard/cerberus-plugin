# Marketplace listing copy

**Name:** Cerberus

**Tagline:** Stop the Lethal Trifecta at the agent tool boundary.

**Short description:** Runtime security checks for AI agent tool calls. Assess sessions, scan MCP tool descriptions, generate starter configs and replay the attack demo, all locally with Cerberus.

**Full description:**

Cerberus is open-core runtime security for AI agent tool execution. It watches the tool boundary for the Lethal Trifecta: private data access, untrusted content and external communication. When a session combines all three, Cerberus can block the outbound call before it runs.

This plugin brings Cerberus into your coding agent. Cerberus is bundled into the plugin, so it works as soon as you add it. There is no install step.

**Tools**

- Assess a session: replay recorded tool calls, plus an optional proposed next call, and get the verdict for each turn, including the layer vector, score, action, blocked status and signals.
- Scan tool descriptions: check MCP tool descriptions for hidden instructions and sensitive file references.
- Generate a config: get a starter Cerberus config and snippet for plain executors, LangChain, the Vercel AI SDK or the OpenAI Agents SDK.
- Attack replay demo: watch a trifecta attack get blocked, next to a benign session that passes.

**Skills**

- Quickstart integration
- Explain a verdict in plain language
- Run the attack replay demo
- Analyze a session transcript

**Requirements:** Node 20.11 or newer. Nothing else to install for the plugin, because `@cerberus-ai/core` 3.1.2 is bundled in `server/cerberus-mcp.bundle.mjs`. To guard your own application, add the library to your project with `npm install @cerberus-ai/core` (or `pip install cerberus-ai` for Python).

**Links**

- Plugin source: https://github.com/Odingard/cerberus-plugin
- Cerberus core: https://github.com/Odingard/cerberus-core
- npm: https://www.npmjs.com/package/@cerberus-ai/core
- PyPI: https://pypi.org/project/cerberus-ai/

**Pricing:** Cerberus core is free and open source (MIT), with 10 free session analyses a month. The Guardian plan is $29/month. Enterprise starts from $12,000/year.

**Publisher:** Odingard Security LLC

**License:** MIT

**Categories / keywords:** security, AI agents, MCP, prompt injection, developer tools
