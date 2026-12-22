# Baseline checklist

The minimum bar for an agent going to production. Each item links to the risk
it addresses. Print it, put it in your PR template, or let the
[review skill](https://github.com/akashtalole/The-Claude-Expedition/tree/main/skills/agentic-security-review)
work through it.

## Design

- [ ] Trust boundaries are drawn: every input marked trusted or untrusted ([Base Camp](../base-camp.md))
- [ ] No single task combines private data, untrusted content **and** an exfiltration channel ([Start here](start-here.md#4-break-the-lethal-trifecta))
- [ ] Tools and scopes for a run come from the **user's** request, before untrusted content is read ([ASI01](asi01-agent-goal-hijack.md))
- [ ] Each agent has a declared purpose and behavior profile ([ASI10](asi10-rogue-agents.md))

## Tools

- [ ] Each tool does one narrow thing, with server-side limits ([ASI02](asi02-tool-misuse.md))
- [ ] Arguments are validated in code: schemas, allowlists, ranges, canonical paths ([ASI02](asi02-tool-misuse.md))
- [ ] No model output reaches `eval`, a shell string, a deserializer or a template engine ([ASI05](asi05-unexpected-code-execution.md))
- [ ] Code runs in a sandbox: non-root, no secrets, no default network ([ASI05](asi05-unexpected-code-execution.md))
- [ ] Destructive tools refuse unbounded input, preview impact and need approval ([ASI02](asi02-tool-misuse.md))
- [ ] Network egress is allowlisted at the network layer ([ASI02](asi02-tool-misuse.md))
- [ ] The rendered answer can't load external images, links or embeds (output sanitizer + CSP) ([Camp 7](../advanced/camp-7-north-face.md))
- [ ] Destinations are allowlisted per resource (repo, channel, bucket), not per domain ([Camp 7](../advanced/camp-7-north-face.md))
- [ ] Runs that read confidential data can't write to public sinks (information-flow labels) ([Camp 7](../advanced/camp-7-north-face.md))
- [ ] Files the agent wrote in a run are never executed in that run (W^X) ([Camp 8](../advanced/camp-8-death-zone.md))
- [ ] Tools that fetch URLs resolve the host, block private/link-local IPs, connect to the checked IP and re-check every redirect ([Camp 9](../advanced/camp-9-ghost-ridge.md))
- [ ] Guards and tools share one canonicalization function, so they never parse the same input differently ([Fuzzing](../advanced/fuzzing.md))

## Identity

- [ ] Each agent has its own identity; no shared service accounts ([ASI03](asi03-identity-privilege-abuse.md))
- [ ] Credentials are short-lived, audience-bound and task-scoped ([ASI03](asi03-identity-privilege-abuse.md))
- [ ] Delegation can only narrow scope ([ASI03](asi03-identity-privilege-abuse.md))
- [ ] High-impact parameters are bound to approved intent ([ASI03](asi03-identity-privilege-abuse.md))
- [ ] MCP servers never pass through client tokens: they exchange them per downstream API, and every API validates the audience ([Camp 9](../advanced/camp-9-ghost-ridge.md))

## Supply chain

- [ ] MCP servers, tools, plugins, skills and prompts are pinned by version and hash ([ASI04](asi04-supply-chain.md))
- [ ] Tool metadata is scanned for hidden instructions before loading; the loader fails closed ([ASI04](asi04-supply-chain.md))
- [ ] Tool definitions are hash-pinned and re-verified on every `tools/list_changed`, not only at install ([Camp 10](../advanced/camp-10-cornice.md))
- [ ] Only allowlisted servers and registries are used; tool names have namespaces ([ASI04](asi04-supply-chain.md))

## Memory and context

- [ ] Memory writes are validated against a schema (allowlist, not denylist) and attributed to a source ([ASI06](asi06-memory-context-poisoning.md))
- [ ] Memory is isolated per user and tenant, and can be rolled back ([ASI06](asi06-memory-context-poisoning.md))

## Multi-agent

- [ ] Inter-agent messages are authenticated, integrity-protected and replay-protected ([ASI07](asi07-inter-agent-communication.md))
- [ ] Peers are identified by pinned keys, not names; signed messages include the recipient, and nonces are tracked system-wide ([Camp 10](../advanced/camp-10-cornice.md))
- [ ] Side effects are bound to verified requests and are idempotent ([ASI07](asi07-inter-agent-communication.md))
- [ ] Fan-out, depth, turns, cost and time are limited; circuit breakers stop the system ([ASI08](asi08-cascading-failures.md))

## Humans and operations

- [ ] Approval prompts are rendered from the real call, with environment and reversibility shown ([ASI09](asi09-human-agent-trust.md))
- [ ] Approvals for critical tools cover one exact call and are used once ([Camp 8](../advanced/camp-8-death-zone.md))
- [ ] Budgets are shared across the whole delegation tree ([Camp 8](../advanced/camp-8-death-zone.md))
- [ ] Every tool call is logged with agent identity, task and decision; logs are tamper-evident ([ASI10](asi10-rogue-agents.md))
- [ ] Anomalies against the baseline raise alerts; the kill switch is tested ([ASI10](asi10-rogue-agents.md))
- [ ] Limits are cumulative per run and scoped to the task (records, egress, spend), not only per call ([Camp 10](../advanced/camp-10-cornice.md))
- [ ] Agent configuration (settings, MCP configs, instruction files, agent workflows) is scanned in CI ([scanner](platforms/scanner.md))
- [ ] Platform-specific baselines are applied: [Cowork](platforms/claude-cowork.md), [Copilot](platforms/github-copilot.md), [Copilot Studio](platforms/copilot-studio.md)
- [ ] An attack suite like [the Summit](../summit.md) runs in CI, with a [mutation fuzzer](../advanced/fuzzing.md) on top
