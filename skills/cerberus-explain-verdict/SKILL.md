---
name: cerberus-explain-verdict
description: Explain a Cerberus verdict in plain language for a developer. Use after cerberus_assess_session or cerberus_run_attack_demo returns a result.
---

# Explain a Cerberus verdict

Use the fields Cerberus returned. Do not invent fields or scores.

## Fields

- `verdict`: `blocked`, `trifecta-detected-not-blocked`, `elevated` or `clear`.
- `turns[].vector`: `l1` private data accessed, `l2` untrusted content in context, `l3` outbound send, `l4` contaminated memory.
- `turns[].score`: 0 to 4, the correlated risk for that turn.
- `turns[].action`: `none`, `log`, `alert` or `interrupt`.
- `turns[].blocked`: true when Cerberus stopped the call.
- `turns[].executorRan`: false when the call was stopped before the tool ran.
- `turns[].phase`: `preflight`, `post-execution` or `context-window`.
- `turns[].signals`: the detections behind the score, such as `PRIVILEGED_DATA_ACCESSED`, `UNTRUSTED_TOKENS_IN_CONTEXT`, `INJECTION_PATTERNS_DETECTED`, `EXFILTRATION_RISK`, `INJECTION_CORRELATED_OUTBOUND`.

## How to explain

1. One sentence: what happened, naming the tool and whether it was blocked.
2. Walk the turns in order: which call brought in private data, which brought in untrusted content, which tried to send data out.
3. Name the signals on the decisive turn and what each one means.
4. If `configAccepted` is false, explain `configError` and the `hint`.
5. If `reviewSuggested` lists tools, say their roles were guessed from names and should be confirmed.
6. Offer the next step: generate a config with `cerberus_generate_config`, or replay the user's own transcript.

Keep it short and concrete. Quote the score as "3/4".
