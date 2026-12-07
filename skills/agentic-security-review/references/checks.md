# Checks per risk

## ASI01 Agent Goal Hijack
- Untrusted content (web, email, files, tool results) enters the context of an agent that can act
- Tool set and scopes are fixed before untrusted content is read, based on the user's request
- External destinations (recipients, domains, repos) are allowlisted in code
- High-impact actions need approval built from the actual call

## ASI02 Tool Misuse & Exploitation
- Tools are narrow; arguments validated (schemas with `additionalProperties: false`, enums, ranges, canonical paths)
- Destructive tools refuse wildcards and unbounded filters; dry run plus approval
- Egress allowlisted (including DNS, image URLs, webhooks)
- Call, cost and turn budgets (`max_turns`, rate limits)
- Claude Code: `deny` rules for dangerous commands, plus `PreToolUse` hooks (Bash rules match text as written)

## ASI03 Identity & Privilege Abuse
- One identity per agent; no shared PATs or service accounts
- Short-lived, audience-bound, task-scoped tokens; no token passthrough (MCP)
- Delegation to subagents narrows tools and scopes (`tools:` in `.claude/agents/*.md`)
- High-impact parameters bound to user intent

## ASI04 Agentic Supply Chain
- MCP servers pinned by exact version (no `@latest`), from trusted sources
- `enableAllProjectMcpServers` is not true; servers opted in explicitly
- Tool descriptions scanned for hidden instructions and invisible Unicode
- Plugins, skills, hooks, CLAUDE.md changes reviewed like code

## ASI05 Unexpected Code Execution
- No `eval`/`exec`/`shell=True`/`pickle.loads`/`yaml.load`/string SQL on model output
- Code execution sandboxed: non-root, no secrets, no default network, resource limits
- No `--dangerously-skip-permissions` / `bypassPermissions` outside disposable isolated environments
- Agent-written dependency changes are pinned and reviewed

## ASI06 Memory & Context Poisoning
- Memory writes validated (no instructions, URLs, addresses) and attributed to a source
- Memory isolated per user and tenant; TTLs and rollback
- RAG ingestion gated

## ASI07 Insecure Inter-Agent Communication
- Messages authenticated (mTLS plus signed messages); nonces and timestamps enforced
- Sender identity not taken from model-written fields
- Side effects bound to verified request IDs, idempotent
- Subagent output treated as untrusted by the parent

## ASI08 Cascading Failures
- Limits on fan-out, depth, turns, cost and time; circuit breakers that stop the system
- Inputs validated at each agent boundary against a system of record

## ASI09 Human-Agent Trust Exploitation
- Approval UIs show the real call, target environment and reversibility, not model prose
- Low-risk actions auto-approved so prompts stay rare
- User-facing action summaries come from the audit log

## ASI10 Rogue Agents
- Declared behavior profile per agent; anomaly alerts
- Kill switch (deny every call plus revoke credentials), tested
- Audit logs tamper-evident and outside the agent's write access
- Agents can't change their own permissions, hooks or monitoring
