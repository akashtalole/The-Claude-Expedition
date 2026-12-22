# Agent platforms

The camps teach controls in a harness you build. Most organizations also
run agents they **configure**: coding agents in the editor and in CI,
desktop agents working on files and email, and low-code agents built by
business teams. The OWASP risks are the same. The controls look different
on each platform.

## One model, many surfaces

Every agent platform answers the same five questions. The answers are where
its security lives:

| Question | Claude Code | Claude Cowork | GitHub Copilot | Copilot Studio |
|---|---|---|---|---|
| **What can it touch?** | Permission rules, sandbox | Connected folders, connector actions, computer-use app list | Approvals, coding-agent firewall, MCP `tools` | Data policies, connector actions |
| **Whose identity does it use?** | Your user; per-server MCP tokens | Your connector accounts | You (editor); app identity plus `COPILOT_MCP_` secrets (coding agent) | End-user or maker credentials; Entra Agent ID |
| **What does it trust as instructions?** | `CLAUDE.md`, skills, subagents, hooks | Skills and plugins | `copilot-instructions.md`, `*.instructions.md`, `AGENTS.md` | Topics and agent instructions |
| **Who approves risky actions?** | `ask` rules, hooks | Manual / automatic approval modes | Manual / Assisted / Allow all; PR review | Sign-in, external threat detection |
| **Who sets policy centrally?** | Managed settings | Admin settings, custom roles, private marketplaces | GitHub org policies, VS Code device policies | Power Platform admin center |

## Platform guides

| Guide | Covers |
|---|---|
| [Claude Code and the Agent SDK](../claude-code-hardening.md) | Permissions, hooks, sandbox, MCP, managed settings, CI |
| [Claude Cowork](claude-cowork.md) | Folders, connectors, browser and computer use, plugins, scheduled tasks, admin controls |
| [GitHub Copilot](github-copilot.md) | VS Code agent mode, the coding agent, code review, instruction files |
| [Microsoft Copilot Studio](copilot-studio.md) | Authentication, maker credentials, data policies, agent identities |
| [Agent config scanner](scanner.md) | Check a repository's agent configuration for all of the above, in CI |

## Five rules that hold on every platform

1. **Instruction files are code.** `CLAUDE.md`, `AGENTS.md`,
   `copilot-instructions.md`, skills and prompt files go straight into the
   model's context. Review them, protect them with CODEOWNERS, and scan them
   for hidden text ([ASI01](../asi01-agent-goal-hijack.md)).
2. **Approvals that never expire aren't approvals.** "Allow all", "Always
   allow", `bypassPermissions` and `/.*/` auto-approve rules turn a human
   check into a rubber stamp ([Camp 8](../../advanced/camp-8-death-zone.md)).
3. **Pin what you run.** MCP servers, plugins, container images and setup
   scripts: exact versions or digests, re-reviewed when they change
   ([Camp 10](../../advanced/camp-10-cornice.md)).
4. **The agent acts as someone. Make it the user, with the least access.**
   No maker credentials, no shared tokens, no literal secrets in config
   ([Camp 3](../../camps/camp-3-identity.md), [Camp 9](../../advanced/camp-9-ghost-ridge.md)).
5. **Read the fine print on isolation.** Each platform's sandbox or firewall
   covers some paths and not others. Copilot's firewall skips MCP servers and
   setup steps, and Cowork's computer use has no sandbox. Find the gaps
   before an attacker does.
