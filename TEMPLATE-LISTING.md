# Cerberus Guardian Grok Bot: template listing

## Listing title

Cerberus Guardian: check AI agent tool calls for the Lethal Trifecta

## Description

Cerberus Guardian is a security helper for developers building AI agents. It runs Cerberus, the open-core runtime security library for agent tool execution, and explains what it finds in plain language. Ask it to generate a starter Cerberus config for LangChain, the Vercel AI SDK, the OpenAI Agents SDK or plain tool executors. Paste an agent session transcript and it replays the calls through Cerberus to show whether private data access, untrusted content and an outbound send lined up, and whether the send would be blocked. It can also scan MCP tool descriptions for poisoning patterns and run the attack replay demo. Everything runs locally on @cerberus-ai/core, which comes bundled with the Cerberus plugin.

## What it does

- **Config generation.** Classifies your tools as private data, untrusted content or outbound, and writes a starter config with the correct call signature for your framework.
- **Session analysis.** Replays a transcript of agent tool calls, plus an optional proposed next call, and returns the real Cerberus verdict for each turn: layer vector, score, action, blocked and signals.
- **Tool description scan.** Flags MCP tool descriptions that carry hidden instructions or sensitive file references.
- **Attack replay demo.** Shows a Lethal Trifecta attack blocked before the send runs, next to a benign session that passes.
- **Plain-language explanations.** Walks through each verdict turn by turn and suggests the next step.

## Setup for a new user

1. Add the Cerberus Guardian template to your Grok Bot.
2. Add the Cerberus plugin from the Marketplace when asked. It provides the Cerberus tools and skills the bot uses, with `@cerberus-ai/core` 3.1.2 bundled in, so there is nothing to install for the plugin.
3. Make sure Node 20.11 or newer is available.
4. To guard your own agent, run `npm install @cerberus-ai/core` in your project (or `pip install cerberus-ai` for Python).
5. Start with one of the example prompts below.

## Example prompts

- "Run the Cerberus attack demo and explain what happened."
- "Generate a Cerberus config for my LangChain agent. Tools: readDatabase (reads customer records), fetchWebPage (fetches a web page), sendReport (emails a report)."
- "Here is my agent session log. Would Cerberus have blocked anything?" (paste the transcript)
- "My agent read customer records and fetched this page. It now wants to call sendEmail with these arguments. Should that go through?"
- "Scan these MCP tool descriptions for poisoning." (paste the tool list)
- "Explain this Cerberus verdict in plain language." (paste the verdict)
- "What does Cerberus check, and how do I add it to a Vercel AI SDK agent?"

## Pricing line (if shown)

Cerberus core is free and open source (MIT), with 10 free session analyses a month. The Guardian plan is $29/month. Enterprise starts from $12,000/year.
