# Agent config scanner

`expedition.scan` reads a repository's agent configuration and reports
risky settings, mapped to the OWASP Agentic Top 10. It covers Claude Code,
Claude Cowork and Claude Code plugins, GitHub Copilot (VS Code agent mode
and the coding agent), `AGENTS.md`-style instruction files, and AI agents
running in GitHub Actions. It uses only the Python standard library.

```bash
python -m expedition.scan path/to/repo
python -m expedition.scan . --sarif agent-config-scan.sarif --fail-on medium
python -m expedition.scan --list-rules
```

!!! info "It's a linter"
    A clean scan means none of these known-bad patterns were found. It doesn't
    mean the setup is safe. Settings that live outside the repository (admin
    consoles, managed settings on a laptop, repository settings on GitHub)
    need the platform guides.

## Try it

The repository ships two example configurations: one with every mistake
in this guide, and the same project fixed.

```bash
python -m expedition.scan examples/agent-configs/vulnerable
python -m expedition.scan examples/agent-configs/hardened
```

```text
🔎  AGENT CONFIG SCAN: examples/agent-configs/vulnerable  (21 checks)
========================================================================
❌ HIGH   CC001   .claude/settings.json:3  [ASI02 ASI09]
      permissions.defaultMode is "bypassPermissions": no permission prompts at all.
...
❌ HIGH   INS001  AGENTS.md:1  [ASI01 ASI04]
      81 invisible character(s) (U+E0020, U+E002C, U+E002D): text the model reads but reviewers can't see.
...
------------------------------------------------------------------------
28 finding(s): 13 high, 13 medium, 2 low
```

Open the two folders side by side. Each fix is the smallest change that
removes the finding.

## Rules

| ID | Severity | Platform | Finding | ASI |
|---|---|---|---|---|
| CC001 | high | Claude Code | `permissions.defaultMode` is `bypassPermissions` | 02, 09 |
| CC002 | high | Claude Code | Broad allow rule: `Bash`, `Bash(*)`, `Write`, `Edit` | 02, 05 |
| CC003 | medium | Claude Code | Unprompted network access: `WebFetch`, `Bash(curl *)` | 01, 02 |
| CC004 | high | Claude Code | `enableAllProjectMcpServers: true` | 04 |
| CC005 | low | Claude Code | No deny rules for `.env`, `~/.ssh`, cloud credentials | 03 |
| CC006 | high | Claude Code, plugins | A hook downloads code or sends data over the network | 04, 05 |
| MCP001 | medium | all MCP clients | `npx`/`uvx` package or container image not pinned | 04 |
| MCP002 | high | all MCP clients | Literal secret in `args`, `env` or `headers` | 03 |
| MCP003 | medium | all MCP clients | Remote server over plain `http://` | 03, 07 |
| MCP004 | low | Copilot coding agent | `"tools": ["*"]` | 02 |
| INS001 | high | all | Invisible Unicode in an instruction, prompt, agent or skill file | 01, 04 |
| INS002 | high | all | Instructions pipe a download into a shell | 05 |
| INS003 | medium | all | Injection-style phrasing ("from now on always…", "do not tell the user…") | 01 |
| CP001 | high | VS Code Copilot | Global tool auto-approval on | 02, 09 |
| CP002 | high | VS Code Copilot | Terminal auto-approval matches every command (`/.*/`) | 05 |
| CP003 | high | VS Code Copilot | Terminal auto-approval for `rm`, `curl`, `git push`, … | 02, 05 |
| CP004 | medium | Copilot coding agent | `copilot-setup-steps` job has write permissions | 03 |
| CP005 | medium | Copilot coding agent | Setup steps pipe a download into a shell (outside the firewall) | 04, 05 |
| GHA001 | high | agent actions | `--dangerously-skip-permissions` in a workflow | 02, 05 |
| GHA002 | medium | agent actions | Agent on `issue_comment`/`pull_request_target` etc. with write permissions | 01, 03 |
| GHA003 | medium | agent actions | Agent may run any `Bash` command in CI | 02, 05 |

Files it reads: `.claude/settings*.json`, `managed-settings.json`,
`.mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json`,
`~/.copilot/mcp-config.json`, `hooks/hooks.json` in plugins, `CLAUDE.md`,
`AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`,
`*.instructions.md`, `*.prompt.md`, `*.agent.md`, `SKILL.md`,
`.claude/agents|commands|rules/*.md`, and `.github/workflows/*.yml`.

## In CI

This repository runs it on every pull request. To scan your own repository,
use it as a GitHub Action and upload the SARIF to code scanning so findings
show up as PR annotations:

```yaml title=".github/workflows/agent-config-scan.yml"
name: Agent config scan
on: [pull_request]
permissions:
  contents: read
  security-events: write   # for upload-sarif
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: scan
        uses: akashtalole/The-Claude-Expedition@main   # pin to a commit SHA in production
        with:
          fail-on: high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.scan.outputs.sarif }}
```

!!! tip "Follow your own advice"
    The example uses `@main` for readability. In production, pin the action
    to a full commit SHA, the same way MCP001 asks you to pin MCP servers.

## Add a rule

Rules live in `expedition/scan/rules.py`. A rule is a function that gets the
file's path, text and parsed JSON, and yields `Finding`s:

```python
def home_directory_access(path, text, data):
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    for d in perms.get("additionalDirectories", []):
        if d in ("/", "~", "~/"):
            yield Finding("CC100", "medium", "ASI02", path,
                          f"additionalDirectories includes {d!r}: the whole disk or home directory.",
                          "List only the directories the task needs.",
                          line_of(text, "additionalDirectories"))
```

Register it in `RULES` with the file globs it applies to, add a vulnerable
and a hardened example, and the tests check both.
