---
name: cerberus-quickstart
description: Add Cerberus (@cerberus-ai/core) to an AI agent so tool calls are checked for the Lethal Trifecta. Use when a developer wants to guard LangChain, Vercel AI SDK, OpenAI Agents SDK or plain tool executors.
---

# Cerberus quickstart

Cerberus is open-core runtime security for AI agent tool execution (MIT). It watches the tool boundary and interrupts the Lethal Trifecta: private data access (L1), untrusted content (L2) and external communication (L3).

## Steps

1. Install in the user's project: `npm install @cerberus-ai/core` (Node 20+). Python projects use `pip install cerberus-ai`.
2. List every tool the agent can call, with a one-line description.
3. Call the `cerberus_generate_config` MCP tool with the framework (`generic`, `langchain`, `vercel-ai` or `openai-agents`) and that tool list.
4. Show the returned snippet and classifications. Ask the user to confirm any tool listed in `reviewSuggested`.
5. Put the snippet into the project, wiring the user's real tools in place of the placeholders.
6. Replay a sample session with `cerberus_assess_session` to show the verdict fields.

## Signatures in @cerberus-ai/core 4.0.0

Verified against the published package source:

- `guard(executors, config, outboundTools, memoryOptions?)`
- `guardLangChain(tools, config)`: tools and config are separate arguments. `config` is `{ cerberus, outboundTools?, memoryOptions? }`.
- `guardVercelAI(tools, config)`: tools and config are separate arguments. `tools` is a name-to-tool map.
- `createCerberusGuardrail(config)`: `tools` goes inside `config` as a name-to-executor map.

The cerberus-core README currently shows the LangChain and Vercel AI calls with one combined object. Use the two-argument form above.

## What to tell Cerberus

- `trustOverrides`: mark private data tools `trusted` and tools that pull outside content `untrusted`.
- `outboundTools`: tools that can send data out. These are the calls Cerberus can block.
- `alertMode: 'interrupt'` blocks; `'alert'` and `'log'` record without blocking.
- `authorizedDestinations`: domains the agent is expected to send to.

Pass every tool the agent can call. Coverage gaps show up on `coverage` in the assessment result.
