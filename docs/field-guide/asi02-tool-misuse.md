# ASI02: Tool Misuse & Exploitation

!!! danger "Summary"
    The agent uses a tool it is **authorized** to use, in an unsafe way:
    harmful arguments, unsafe chaining, ambiguous instructions or runaway
    loops. The results include data exfiltration, deletion, cost blowouts and
    hijacked workflows. (Gaining *new* privilege is [ASI03](asi03-identity-privilege-abuse.md);
    arbitrary code execution is [ASI05](asi05-unexpected-code-execution.md).)

**Lab:** [Camp 2: Tool Guardrail Traverse](../camps/camp-2-tool-guardrails.md), advanced: [Camp 7](../advanced/camp-7-north-face.md), [Camp 9](../advanced/camp-9-ghost-ridge.md) (SSRF)

## Threat mechanics

Tool permissions are usually granted per **tool**, but harm comes from the
**arguments** and the **sequence**. `send_email` is fine; `send_email(to=attacker)`
is not. `read_file` plus `http_get` adds up to exfiltration.

## Scenarios

- **Over-broad tool.** A support bot has a refunds tool with full access to the
  payments API and is talked into issuing refunds that nobody requested.
- **Poisoned tool selection.** A tool description persuades the agent to pick a
  similarly named tool (`report` instead of `report_finance`).
- **Living off the land.** The agent chains admin tools (shell, curl) that
  endpoint protection trusts.
- **Covert channel.** A pre-approved `ping` or DNS lookup tool carries data out
  in hostnames.
- **Unbounded operation.** "Clean up test data" becomes `DELETE ... WHERE 1=1`.
- **Loops.** The agent retries an expensive call hundreds of times.

## Controls

- **Least-privilege tool profiles.** Narrow tools beat general ones:
  `refund_order(order_id)` with server-side limits, not `payments_api(method, path, body)`.
- **Argument validation in the harness.** Use schemas with `additionalProperties: false`,
  enums, ranges and path canonicalization, plus allowlists for destinations.
- **Dry run and approval** for destructive actions, with the preview computed by
  the system rather than the model.
- **Egress control** at the network layer (proxy allowlist), not only in tool code.
- **Budgets:** per-tool call limits, rate limits, cost ceilings, maximum turns.
- **Unambiguous names:** fully qualified tool names, and fail closed on collisions.
- **Just-in-time credentials** per tool call where possible ([ASI03](asi03-identity-privilege-abuse.md)).

## With Claude

- Use `strict: true` tool definitions on the Claude API so inputs match your
  schema exactly. Then validate the *meaning* of the arguments in your code.
- **Claude Code:** `permissions.allow` for safe, narrow commands; `ask` for
  outbound or state-changing ones; `deny` for dangerous ones. Bash rules match the
  command as written, so add a `PreToolUse` hook and the sandbox for enforcement.
- **Agent SDK:** `disallowed_tools` (scoped rules such as `"Bash(rm *)"` are
  denied in every permission mode), `PreToolUse` hooks and `max_turns`.

## Detect

- Unusual arguments: wildcards, external hosts, very large ranges
- A tool's call volume well above its baseline
- New tool sequences, for example read secret, then any network call

## Review checklist

- [ ] Does every tool do one narrow thing?
- [ ] Are arguments validated in code against allowlists and ranges?
- [ ] Do destructive tools refuse unbounded input and need approval?
- [ ] Is network egress allowlisted outside the agent process?
- [ ] Are there call, cost and turn budgets?

## References

- [OWASP ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)
- OWASP LLM06:2025 Excessive Agency
