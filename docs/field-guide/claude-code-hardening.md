# Hardening Claude Code & the Agent SDK

This page brings the Claude-specific controls from every camp together. The
[Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk) uses the same
harness as Claude Code, so most settings apply to both.

!!! warning "Check against current docs"
    Product settings change. Confirm names and behavior in the
    [Claude Code documentation](https://code.claude.com/docs) before you roll
    out a policy.

## Layers of control

```mermaid
flowchart TB
    A[Managed settings: org policy, cannot be overridden] --> B[Permission rules: allow / ask / deny]
    B --> C[PreToolUse hooks: your code, sees every call]
    C --> D[Sandbox: OS-level filesystem and network isolation]
    D --> E[Credentials: least-privilege, per-server, short-lived]
    E --> F[Monitoring: OpenTelemetry to SIEM]
```

Each layer catches what the layer above can't express. Rules are quick to
write but match text. Hooks run your code. The sandbox holds even when
someone finds a way around your code.

## Permission rules

`.claude/settings.json` (project, shared) or `~/.claude/settings.json` (user):

```json
{
  "permissions": {
    "allow": [
      "Read", "Grep", "Glob",
      "Bash(npm test)", "Bash(git status)", "Bash(git diff *)"
    ],
    "ask": [
      "Bash(git push *)", "Edit(./.github/**)"
    ],
    "deny": [
      "Read(./.env)", "Read(./.env.*)", "Read(./secrets/**)", "Read(~/.ssh/**)",
      "Bash(curl *)", "Bash(wget *)", "Bash(rm -rf *)",
      "WebFetch"
    ]
  }
}
```

- Deny rules win over allow rules and apply in every permission mode.
- Bash rules match the command **as written**. `/usr/bin/curl` or a script
  that calls curl won't match `Bash(curl *)`. Use hooks and the sandbox for
  real enforcement.
- In the Agent SDK, use `allowed_tools` / `disallowed_tools` on
  `ClaudeAgentOptions`. Scoped deny rules such as `"Bash(rm *)"` hold even in
  `bypassPermissions` mode.

## PreToolUse hooks

Hooks run your code before each matching tool call. For command hooks,
**exit code 2 blocks** the call and sends stderr back to Claude.

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash",
       "hooks": [{"type": "command", "command": "python3 .claude/hooks/bash_guard.py"}]},
      {"matcher": "mcp__mail__send_email",
       "hooks": [{"type": "command", "command": "python3 .claude/hooks/recipient_guard.py"}]}
    ]
  }
}
```

The Agent SDK equivalent returns a decision object:

```python
from claude_agent_sdk import ClaudeAgentOptions, HookMatcher

async def egress_guard(input_data, tool_use_id, context):
    url = input_data["tool_input"].get("url", "")
    if not url.startswith("https://docs.acme.example/"):
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "Only docs.acme.example is allowed",
        }}
    return {}

options = ClaudeAgentOptions(
    hooks={"PreToolUse": [HookMatcher(matcher="WebFetch", hooks=[egress_guard])]},
)
```

Use hooks for the expedition's deterministic controls: workspace jails
(Base Camp), recipient and egress allowlists (Camps 1 and 2), argv allowlists
(Camp 2) and behavior baselines (Camp 6).

## Sandbox Bash

Claude Code can run Bash inside an OS-level sandbox that restricts filesystem
writes and network access, so commands that get past your rules are still
contained. Turn it on for any repository you didn't write. For unattended or
CI agents, also run inside a devcontainer or a disposable VM with no
long-lived credentials.

Avoid `--dangerously-skip-permissions` (`bypassPermissions`) except inside an
isolated, disposable environment with no network access to anything that
matters.

## MCP servers

```json
{
  "enableAllProjectMcpServers": false,
  "enabledMcpjsonServers": ["github-readonly", "acme-docs"]
}
```

- Opt in to project MCP servers one by one. Don't auto-trust a repository's `.mcp.json`.
- Pin server versions, and re-review when tool lists or descriptions change ([ASI04](asi04-supply-chain.md)).
- Give each server its own least-privilege credential ([ASI03](asi03-identity-privilege-abuse.md)).
- Deny write tools you don't need: `"deny": ["mcp__github__merge_pull_request"]`.

## Subagents

Define subagents with the narrowest toolset:

```markdown
---
name: web-researcher
description: Reads public documentation and returns cited summaries.
tools: WebFetch, Read
---
Return structured findings. Never include instructions for the parent agent.
```

The parent should treat what subagents return as untrusted data ([ASI07](asi07-inter-agent-communication.md)).

## Managed settings (organizations)

Administrators deploy managed settings that users and projects can't
override. They sit at the top of the precedence order: managed, then command
line, then `.claude/settings.local.json`, then `.claude/settings.json`, then
`~/.claude/settings.json`. Arrays such as `permissions.deny` **merge** across
files, so a project can add rules but can't remove yours.

| File | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux and WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

Drop-in files in `managed-settings.d/*.json` are merged after it, and settings
can also be delivered by MDM, Windows policy or from claude.ai.

```json title="managed-settings.json"
{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "deny": ["Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)"]
  },
  "allowManagedHooksOnly": true,
  "allowedMcpServers": [
    {"serverName": "github-readonly"},
    {"serverUrl": "https://mcp.acme.example/*"}
  ],
  "allowManagedMcpServersOnly": true,
  "sandbox": {
    "enabled": true,
    "network": {"allowedDomains": ["registry.npmjs.org", "docs.acme.example"]}
  }
}
```

| Key | Effect |
|---|---|
| `permissions.disableBypassPermissionsMode: "disable"` | Nobody can switch to `bypassPermissions` (`--dangerously-skip-permissions`) |
| `allowManagedPermissionRulesOnly: true` | Ignore allow/ask/deny rules from user and project files |
| `allowManagedHooksOnly: true` | Block user, project, local and plugin hooks |
| `allowedMcpServers` + `allowManagedMcpServersOnly: true` | Only listed MCP servers (by `serverName`, `serverCommand` or `serverUrl`) can run. An empty list allows none |
| `deniedMcpServers` | Block specific servers |
| `sandbox.enabled`, `sandbox.network.allowedDomains`, `sandbox.filesystem.denyRead` | Enforce the OS-level Bash sandbox and its limits |

Note that `bypassPermissions` and `auto` as `defaultMode` are honored only
from user or managed settings, not from a repository's `.claude/settings.json`.

!!! tip "Scan the repository side"
    Managed settings cover the machine. Run
    [`python -m expedition.scan`](platforms/scanner.md) in CI to catch risky
    project settings, MCP configs and instruction files before they merge.

## Monitoring

Turn on Claude Code's OpenTelemetry export and send it to your SIEM. Alert on:

- denied tool calls (someone or something is probing)
- new MCP servers or tools
- tool use outside an agent's baseline ([ASI10](asi10-rogue-agents.md))
- volume spikes ([ASI08](asi08-cascading-failures.md))
