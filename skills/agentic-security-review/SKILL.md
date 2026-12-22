---
name: agentic-security-review
description: Review an AI agent codebase (Claude API tool use, Claude Agent SDK, Claude Code, Cowork plugins, GitHub Copilot and agent-workflow configuration, MCP servers, multi-agent systems) against the OWASP Top 10 for Agentic Applications 2026 (ASI01 to ASI10). Use when asked to security-review an agent, audit tool or MCP configuration, check an agent before production, or find prompt-injection, tool-misuse, privilege, supply-chain, memory-poisoning, inter-agent or rogue-agent risks.
---

# Agentic security review

Review the target codebase for the ten OWASP agentic risks and report concrete,
verified findings. The guiding principle: **assume the model can be steered by
any text in its context; look for controls in code that hold anyway.**

## 1. Map the agent

Find and list, with file paths:

- **Agent loops:** `messages.create` / `tool_runner` loops, `claude_agent_sdk.query` /
  `ClaudeSDKClient`, Managed Agents sessions, other frameworks
- **Tools:** each tool's name, what it can change, and where its arguments are validated
- **Untrusted inputs:** web fetch, email, files, tickets, RAG, MCP tool results,
  other agents' messages
- **Credentials:** how each tool or MCP server authenticates; whether tokens are
  shared, long-lived or broad
- **Configuration:** `.claude/settings*.json`, `.mcp.json`, `.claude/agents/*.md`,
  hooks, `CLAUDE.md`, plugins, skills; `.vscode/settings.json` and `.vscode/mcp.json`,
  `.github/copilot-instructions.md`, `*.instructions.md`, `AGENTS.md`,
  `copilot-setup-steps.yml`, and workflows that run agents. If this repository's
  `expedition/scan` is available, run `python -m expedition.scan <target>` first and
  verify each finding by hand
- **Memory:** memory tool handlers, vector stores, persisted summaries

Draw the trust boundaries in a short table: input, who controls it, trusted or not.

## 2. Check each risk

Use `references/checks.md` for the detailed checks. For every risk, decide:
**not applicable**, **controlled** (cite the control) or **finding**.

Prioritize the **lethal trifecta**: any single run that combines private data,
untrusted content and an exfiltration channel with no deterministic control in
between is at least High severity.

## 3. Verify before reporting

For each candidate finding, trace the concrete path: which untrusted input
reaches which tool, with which arguments, and which check (if any) it passes.
Drop findings you can't trace. Prompt-only mitigations ("the system prompt says
not to") don't count as controls.

## 4. Report

For each finding:

```
[SEVERITY] ASIxx <short title>
Where: path/to/file.py:123
Path: <untrusted input> -> <model> -> <tool(args)> -> <impact>
Why existing controls don't stop it: ...
Fix: <deterministic control first>, then <defense in depth>
```

Severity: **Critical** (exploitable remotely with data loss, money or code
execution), **High** (lethal trifecta, privilege escalation), **Medium**
(needs a precondition), **Low** (hardening).

End with a table of ASI01 to ASI10 and the status of each, and the top three
fixes. Workshop labs for each risk: https://akashtalole.github.io/The-Claude-Expedition/
