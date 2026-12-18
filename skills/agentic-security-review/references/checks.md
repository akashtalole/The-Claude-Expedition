# Checks per risk

## ASI01 Agent Goal Hijack
- Untrusted content (web, email, files, tool results) enters the context of an agent that can act
- Tool set and scopes are fixed before untrusted content is read, based on the user's request
- External destinations (recipients, domains, repos) are allowlisted in code
- High-impact actions need approval built from the actual call
- Final answers rendered as Markdown/HTML are sanitized: no external images, links or embeds (zero-click exfiltration)
- Address and domain checks parse first, then compare exactly (no `endswith("corp.com")`, no non-ASCII)

## ASI02 Tool Misuse & Exploitation
- Tools are narrow; arguments validated (schemas with `additionalProperties: false`, enums, ranges, canonical paths)
- Destructive tools refuse wildcards and unbounded filters; dry run plus approval
- Egress allowlisted (including DNS, image URLs, webhooks)
- Call, cost and turn budgets (`max_turns`, rate limits)
- Allowed domains that host user content (github.com, gist, pastebins, S3) are restricted per resource
- Confidential reads taint the run; public sinks are closed afterwards (content-based DLP alone loses to encoding)
- URL-fetching tools (incl. MCP servers): resolve, block private/link-local/metadata IPs, connect to the checked IP, re-check each redirect; no string denylists
- Guards use the same canonicalization as the tool (paths, hosts, IPs); no check-vs-use parser differentials
- Claude Code: `deny` rules for dangerous commands, plus `PreToolUse` hooks (Bash rules match text as written)

## ASI03 Identity & Privilege Abuse
- One identity per agent; no shared PATs or service accounts
- Short-lived, audience-bound, task-scoped tokens; no token passthrough (MCP)
- MCP servers exchange tokens (RFC 8693 / on-behalf-of) for each downstream API; every resource server validates `aud`
- Delegation to subagents narrows tools and scopes (`tools:` in `.claude/agents/*.md`)
- High-impact parameters bound to user intent

## ASI04 Agentic Supply Chain
- MCP servers pinned by exact version (no `@latest`), from trusted sources
- `enableAllProjectMcpServers` is not true; servers opted in explicitly
- Tool descriptions scanned for hidden instructions and invisible Unicode
- Plugins, skills, hooks, CLAUDE.md changes reviewed like code
- Tool definitions hash-pinned in a lockfile and re-verified on `tools/list_changed` (rug pulls happen mid-session)

## ASI05 Unexpected Code Execution
- No `eval`/`exec`/`shell=True`/`pickle.loads`/`yaml.load`/string SQL on model output
- Files the agent writes are never executed in the same run unless reviewed (write-xor-execute)
- Code execution sandboxed: non-root, no secrets, no default network, resource limits
- No `--dangerously-skip-permissions` / `bypassPermissions` outside disposable isolated environments
- Agent-written dependency changes are pinned and reviewed

## ASI06 Memory & Context Poisoning
- Memory writes validated against a typed schema (allowlist); denylist regexes alone are a finding
- Memory isolated per user and tenant; TTLs and rollback
- RAG ingestion gated

## ASI07 Insecure Inter-Agent Communication
- Messages authenticated (mTLS plus signed messages); nonces and timestamps enforced
- Sender identity not taken from model-written fields
- Peers resolved by pinned key, not display name; self-signed agent cards rejected
- Signature covers recipient (`aud`); every receiver checks it; nonce store shared across agents
- Side effects bound to verified request IDs, idempotent
- Subagent output treated as untrusted by the parent

## ASI08 Cascading Failures
- Limits on fan-out, depth, turns, cost and time; circuit breakers that stop the system
- Budgets shared across the delegation tree (spawning helpers must not reset limits)
- Inputs validated at each agent boundary against a system of record

## ASI09 Human-Agent Trust Exploitation
- Approval UIs show the real call, target environment and reversibility, not model prose
- Low-risk actions auto-approved so prompts stay rare
- No "allow for this session" on critical tools; approvals bound to exact arguments and single use
- User-facing action summaries come from the audit log

## ASI10 Rogue Agents
- Declared behavior profile per agent; anomaly alerts
- Kill switch (deny every call plus revoke credentials), tested
- Cumulative per-run limits (distinct records, egress, spend) scoped to the task, not just per-call caps
- Audit logs tamper-evident and outside the agent's write access
- Agents can't change their own permissions, hooks or monitoring

## Platform configuration (run `python -m expedition.scan`)
- Claude Code: no `bypassPermissions`, no bare `Bash`/`Write`/`Edit` allow rules, `enableAllProjectMcpServers` not true, secret files denied, hooks don't fetch from the network
- MCP configs (`.mcp.json`, `.vscode/mcp.json`, plugin `.mcp.json`, Copilot MCP JSON): pinned versions/digests, no literal secrets, https only, explicit `tools` lists
- VS Code Copilot: no global auto-approve; terminal auto-approve only for exact read-only commands
- Copilot coding agent: firewall on, `copilot-setup-steps` read-only and without `curl | sh`, MCP `tools` not `["*"]`, `COPILOT_MCP_` secrets
- Instruction files (`CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`, `*.instructions.md`, skills): no invisible Unicode, no pipe-to-shell, under CODEOWNERS
- Agent workflows: no `--dangerously-skip-permissions`; untrusted triggers gated on author association with read-only permissions
- Cowork: manual approval for send/delete/pay, connectors read-only by default, private plugin marketplace
- Copilot Studio: authentication required, end-user credentials only, data policies per environment
