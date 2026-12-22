# GitHub Copilot

Copilot has three agentic surfaces, each with its own controls:

| Surface | Runs where | Main risks |
|---|---|---|
| **Agent mode in VS Code** | Your machine, as you | Terminal commands and MCP tools approved too broadly (ASI02, ASI05); workspace MCP servers start from a repo you just cloned (ASI04) |
| **Copilot coding agent** (cloud agent) | A GitHub Actions runner or cloud sandbox; opens pull requests | Prompt injection through issues and repo files (ASI01); MCP tools run without approval (ASI02); setup steps outside the firewall (ASI05) |
| **Copilot code review** | GitHub | Reads instructions from the PR's own head branch (ASI01) |

!!! warning "Check against current docs"
    Setting names below come from the
    [VS Code](https://code.visualstudio.com/docs/agents/run/security) and
    [GitHub Copilot](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations)
    docs as of December 2026. VS Code is moving from the "Local" agent harness
    (deprecated, removal planned for February 2027) to the "Copilot harness",
    and some settings differ between them.

## Agent mode in VS Code

### Approvals

| Setting | What it does | Recommendation |
|---|---|---|
| Permission level: **Manual** / **Assisted** / **Allow all** | Manual asks for each tool call; Assisted has a model review calls; Allow all skips ordinary confirmations | Manual for anything touching production, secrets or shared branches |
| `chat.tools.terminal.autoApprove` | Command prefixes or `/regex/` → `true` (run without asking) or `false` (always ask). Explicit ask rules beat allow rules | Approve only exact read-only commands; set `rm`, `curl`, `git push` to `false` |
| `chat.tools.terminal.enableAutoApprove` | Turns rule-based terminal auto-approval off entirely | `false` on sensitive machines |
| `chat.tools.urls.autoApprove` | URLs the agent may contact without asking | Approval lets the agent *contact* a site. It doesn't make the response trustworthy |
| `chat.tools.eligibleForAutoApproval` | Per tool: `false` means the tool always asks | Set `false` for tools that send, delete or deploy |

```jsonc title=".vscode/settings.json"
{
  "chat.tools.terminal.autoApprove": {
    "npm test": true,
    "git status": true,
    "rm": false,
    "curl": false,
    "git push": false
  }
}
```

!!! danger "Rules match text, not intent"
    `"/.*/": true` approves everything. `"npm": true` also approves
    `npm exec some-package`. Write exact commands, or anchored regexes like
    `"/^npm run lint$/"`. This is the same lesson as
    [Camp 2](../../camps/camp-2-tool-guardrails.md) and the
    [fuzzer](../../advanced/fuzzing.md).

### MCP servers and Workspace Trust

- Workspace MCP config (`.vscode/mcp.json` with `servers`, or `.mcp.json`
  with `mcpServers` for the Copilot harness) **inherits Workspace Trust**. In
  a trusted workspace these servers start **without a separate prompt**,
  including after the config changes.
- So the Workspace Trust prompt is your MCP review. Before you trust a cloned
  repo, read its MCP config, tasks and hooks. Run
  `python -m expedition.scan` on it ([scanner](scanner.md)).
- Keep secrets out of shared config. Use `${input:id}` with `"password": true`
  (Local harness) or `${ENV_VAR}` references, never literal tokens.
- **MCP: Reset Trust** resets MCP trust decisions (not Workspace Trust or tool
  approvals).

### Enterprise policies

Precedence, highest first: GitHub organization/enterprise settings, Copilot
enterprise-managed settings, VS Code device policies, then user and workspace
settings. Useful policies:

| Policy | Effect |
|---|---|
| `ChatToolsAutoApprove` | Prevent users from turning on global auto-approval |
| `ChatToolsTerminalEnableAutoApprove` = `false` | Turn off rule-based terminal auto-approval |
| `ChatToolsEligibleForAutoApproval` | Force specific tools to always ask |
| `ChatAgentMode` | Disable agent mode entirely |
| `ChatApprovedAccountOrganizations` | Only allow sign-in with accounts from your organizations |
| Managed `allowedMcpServers` / `deniedMcpServers` | Allow or deny MCP servers by URL, command or name |

Check what is in force with **Developer: Policy Diagnostics**.

## Copilot coding agent

### What GitHub enforces for you

- Only users with **write access** can trigger it. Comments from others never
  reach it.
- It pushes only to its own `copilot/` branches (or the branch of a PR you
  asked it to work on), and can't run `git push` itself. Branch protections
  and required checks still apply.
- Its PRs are drafts that a human must review and merge. The person who asked
  for the change can't approve it.
- **Actions workflows don't run on its PRs** until someone with write access
  clicks *Approve and run workflows*.
- Hidden text in HTML comments in issues and PR comments isn't passed to the
  agent.
- New code is checked with CodeQL, the GitHub Advisory Database (new
  dependencies) and secret scanning.
- Commits are signed and co-authored by the requester, with links to session
  logs.

### What you configure

**Firewall.** On by default, with a recommended allowlist (package
registries, OS and container registries). Add your own hosts at repository
or organization level, and keep "Disable firewall" off. Know its limits:

!!! warning "The firewall doesn't cover everything"
    Per GitHub's docs, the firewall applies only to processes the agent starts
    through its Bash tool (and the built-in Playwright MCP server). It does
    **not** apply to other MCP servers, or to commands in
    `copilot-setup-steps.yml`. It doesn't work with self-hosted or Windows
    runners. GitHub says it "should not be considered a comprehensive security
    solution".

**MCP servers.** Configured as JSON in repository settings. Copilot uses
their tools **without asking for approval**, so the `tools` allowlist is the
only gate:

```json
{
  "mcpServers": {
    "sentry": {
      "type": "local",
      "command": "npx",
      "args": ["@sentry/mcp-server@0.17.1"],
      "tools": ["get_issue_details", "get_issue_summary"],
      "env": {"SENTRY_ACCESS_TOKEN": "${COPILOT_MCP_SENTRY_ACCESS_TOKEN}"}
    }
  }
}
```

- List read-only tools by name. Don't use `"tools": ["*"]`.
- Only secrets named `COPILOT_MCP_*` are passed to MCP configuration. Give
  each one the narrowest token the server needs.
- Pin versions. Remote servers that use OAuth aren't supported.

**Setup steps.** `.github/workflows/copilot-setup-steps.yml` must have one
job named `copilot-setup-steps`. It runs **before** the agent and **outside**
the firewall, so treat it like any CI job: `permissions: contents: read`,
pinned actions, no `curl | sh`.

## Instructions files are prompts

Copilot loads these automatically:

| File | Read by |
|---|---|
| `.github/copilot-instructions.md` | Chat, agent mode, coding agent, code review |
| `.github/instructions/*.instructions.md` (with `applyTo` globs) | Same, for matching paths |
| `AGENTS.md` (nearest in the tree wins), root `CLAUDE.md` or `GEMINI.md` | Agents |
| `.github/prompts/*.prompt.md` | Local-harness prompt files |

Anyone who can change these files can steer the agent
([ASI01](../asi01-agent-goal-hijack.md)). **Code review reads them from the
PR's head branch**, so a pull request can change the instructions used to
review it.

- Put instruction files under `CODEOWNERS` and require review for them.
- Reject invisible Unicode and "pipe to shell" setup steps in CI (the
  [scanner](scanner.md) does both).
- Use `excludeAgent` frontmatter to keep a file away from `code-review` or
  `cloud-agent` when it isn't meant for them.

## Baseline checklist

- [ ] No global auto-approval; terminal auto-approval only for exact read-only commands.
- [ ] Workspace Trust granted only after reviewing MCP config, tasks and hooks.
- [ ] Coding agent firewall on; custom allowlist reviewed; workflows on agent PRs need approval.
- [ ] Coding agent MCP servers list specific read-only `tools`, with `COPILOT_MCP_` secrets and pinned versions.
- [ ] `copilot-setup-steps.yml` has read-only permissions and no `curl | sh`.
- [ ] Instruction files are under CODEOWNERS and scanned in CI.
- [ ] Enterprise policies block global auto-approval and restrict MCP servers.

Sources: [VS Code: Security](https://code.visualstudio.com/docs/agents/run/security),
[VS Code: Approvals](https://code.visualstudio.com/docs/agents/run/approvals),
[VS Code: Manage MCP servers](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers),
[VS Code: Manage AI settings](https://code.visualstudio.com/docs/enterprise/manage-ai-settings),
[Coding agent: risks and mitigations](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations),
[Coding agent: firewall](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall),
[Coding agent: MCP](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/extend-coding-agent-with-mcp),
[Coding agent: environment](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment),
[Repository instructions](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions).
