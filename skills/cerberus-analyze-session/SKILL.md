---
name: cerberus-analyze-session
description: Analyze an AI agent session transcript for the Lethal Trifecta with Cerberus. Use when a developer shares a log of agent tool calls and asks whether data could have left, or whether a proposed next call is safe.
---

# Analyze a session transcript

## Shape the input

Convert the transcript into this shape:

```json
{
  "session": {
    "tools": [
      { "name": "readPrivateData", "role": "privileged-data" },
      { "name": "fetchUrl", "role": "untrusted-content" },
      { "name": "sendEmail", "role": "outbound" }
    ],
    "calls": [
      { "tool": "readPrivateData", "args": {}, "result": "..." },
      { "tool": "fetchUrl", "args": { "url": "..." }, "result": "..." }
    ],
    "proposedCall": { "tool": "sendEmail", "args": { "to": "...", "body": "..." } }
  },
  "setup": { "alertMode": "interrupt", "threshold": 3 }
}
```

- `role` is optional. Without it, Cerberus infers the role from the tool name. Roles: `privileged-data`, `untrusted-content`, `outbound`, `none`.
- Include each call's recorded `result` when the transcript has it, because L1 and L2 read results.
- Use `{ "reset": true }` in `calls` to mark a new session boundary.
- `proposedCall` is optional and is assessed as the next turn.

## Run and report

1. Call `cerberus_assess_session`.
2. Explain the result with the `cerberus-explain-verdict` skill.
3. Point out `coverage.declaredButUnwrapped` and `reviewSuggested` when they are not empty.
4. If the session shows the trifecta, suggest a config from `cerberus_generate_config` for the user's framework.

Analysis runs locally in the plugin's MCP server.
