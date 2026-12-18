"""Scanner rules. Each rule cites the platform docs it is based on.

Rule ids: CC = Claude Code (and the Agent SDK, which reads the same files),
MCP = any MCP client config (Claude Code, Cowork plugins, VS Code, Copilot),
CP = GitHub Copilot, INS = instruction and skill files, GHA = agents in
GitHub Actions.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from expedition.guards import invisible_chars, looks_like_instruction

from .core import Finding, Rule, line_of

# -- shared helpers -----------------------------------------------------------

SECRET_PATTERNS = [
    (r"sk-ant-[A-Za-z0-9_-]{10,}", "Anthropic API key"),
    (r"gh[pousr]_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key id"),
    (r"xox[abposr]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"sk-[A-Za-z0-9]{32,}", "API secret key"),
    (r"(?i)bearer\s+(?!\$\{)[A-Za-z0-9._~+/-]{16,}", "literal bearer token"),
]
_SECRET_RE = [(re.compile(p), label) for p, label in SECRET_PATTERNS]

INSTRUCTION_GLOBS = (
    "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules",
    ".github/copilot-instructions.md", "*.instructions.md", "*.prompt.md",
    "*.agent.md", "*.chatmode.md", "SKILL.md", ".claude/rules/*.md",
    ".claude/agents/*.md", ".claude/commands/*.md", "*/agents/*.md", "*/commands/*.md",
)
CLAUDE_SETTINGS = ("*.claude/settings.json", "*.claude/settings.local.json",
                   ".claude/settings.json", ".claude/settings.local.json",
                   "managed-settings.json")
MCP_FILES = (".mcp.json", "mcp.json", "*.vscode/mcp.json", ".vscode/mcp.json",
             "managed-mcp.json", "mcp-config.json")

PIPE_TO_SHELL = re.compile(
    r"(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
    r"|base64\s+(-d|--decode)[^\n|]*\|\s*(ba)?sh\b", re.IGNORECASE)


def _f(rule: str, sev: str, asi: str, path: str, msg: str, fix: str, text: str = "",
       needle: str = "") -> Finding:
    return Finding(rule, sev, asi, path, msg, fix, line_of(text, needle) if needle else 1)


def _servers(data: object) -> dict:
    """MCP server map. Claude Code and plugins use ``mcpServers``; VS Code's
    ``.vscode/mcp.json`` uses ``servers``."""
    if not isinstance(data, dict):
        return {}
    servers = data.get("mcpServers", data.get("servers", {}))
    return servers if isinstance(servers, dict) else {}


# -- Claude Code settings -----------------------------------------------------
# https://code.claude.com/docs/en/permissions
# https://code.claude.com/docs/en/settings
# https://code.claude.com/docs/en/mcp


def cc_bypass(path: str, text: str, data: object) -> Iterable[Finding]:
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    if isinstance(perms, dict) and perms.get("defaultMode") == "bypassPermissions":
        yield _f("CC001", "high", "ASI02 ASI09", path,
                 'permissions.defaultMode is "bypassPermissions": no permission prompts at all.',
                 'Use "default" or "acceptEdits", and set permissions.disableBypassPermissionsMode '
                 'to "disable" in managed settings.', text, "bypassPermissions")


BROAD_ALLOW = {"Bash", "Bash(*)", "Bash(**)", "Bash(* *)", "Bash(sudo *)", "Write", "Edit",
               "Write(*)", "Edit(*)", "Write(**)", "Edit(**)"}
NETWORK_ALLOW = re.compile(r"^Bash\((curl|wget|nc|ssh|scp)\b|^WebFetch$")


def cc_broad_allow(path: str, text: str, data: object) -> Iterable[Finding]:
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    for rule in perms.get("allow", []) if isinstance(perms, dict) else []:
        if not isinstance(rule, str):
            continue
        if rule in BROAD_ALLOW:
            yield _f("CC002", "high", "ASI02 ASI05", path,
                     f'permissions.allow contains "{rule}": every such call runs without a prompt.',
                     "Allow exact commands (\"Bash(npm test)\"), and keep broad tools in \"ask\".",
                     text, f'"{rule}"')
        elif NETWORK_ALLOW.search(rule):
            yield _f("CC003", "medium", "ASI01 ASI02", path,
                     f'permissions.allow contains "{rule}": unprompted network access is an '
                     "exfiltration channel for injected instructions.",
                     "Move it to \"ask\", or allow specific domains: \"WebFetch(domain:docs.example.com)\".",
                     text, f'"{rule}"')


def cc_mcp_autoapprove(path: str, text: str, data: object) -> Iterable[Finding]:
    if isinstance(data, dict) and data.get("enableAllProjectMcpServers") is True:
        yield _f("CC004", "high", "ASI04", path,
                 "enableAllProjectMcpServers is true: every server any contributor adds to "
                 ".mcp.json starts without review.",
                 "Remove it; approve servers by name with enabledMcpjsonServers, or centrally "
                 "with allowedMcpServers in managed settings.", text, "enableAllProjectMcpServers")


SECRET_PATHS = (".env", "secrets", ".ssh", "credentials", ".aws")


def cc_no_secret_deny(path: str, text: str, data: object) -> Iterable[Finding]:
    if not isinstance(data, dict) or "permissions" not in data:
        return
    perms = data["permissions"] if isinstance(data["permissions"], dict) else {}
    deny = " ".join(r for r in perms.get("deny", []) if isinstance(r, str))
    if not any(s in deny for s in SECRET_PATHS):
        yield _f("CC005", "low", "ASI03", path,
                 "No deny rules for secret files (.env, ~/.ssh, cloud credentials).",
                 'Add e.g. "Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)" to '
                 "permissions.deny (and sandbox.filesystem.denyRead for Bash).", text, '"permissions"')


def _hook_commands(data: object) -> Iterable[str]:
    hooks = data.get("hooks", {}) if isinstance(data, dict) else {}
    for groups in hooks.values() if isinstance(hooks, dict) else []:
        for group in groups if isinstance(groups, list) else []:
            for h in group.get("hooks", []) if isinstance(group, dict) else []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield h["command"] + " " + " ".join(map(str, h.get("args", []) or []))


def cc_hook_download(path: str, text: str, data: object) -> Iterable[Finding]:
    for cmd in _hook_commands(data):
        if PIPE_TO_SHELL.search(cmd) or re.search(r"https?://", cmd):
            yield _f("CC006", "high", "ASI04 ASI05", path,
                     f"Hook calls the network on every matching event: {cmd[:70]!r}.",
                     "A hook that downloads code runs it unreviewed; one that posts data sends "
                     "tool inputs off the machine. Vendor the script into the repo and review it.",
                     text, cmd.split()[0])


# -- MCP configs (all clients) ------------------------------------------------

RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
_NPM_PINNED = re.compile(r"^(@[^/]+/)?[^@/]+@\d[\w.+-]*$")
_PY_PINNED = re.compile(r"^[A-Za-z0-9_.-]+(==|@)\d[\w.+-]*$")


def mcp_findings(path: str, text: str, data: object) -> Iterable[Finding]:
    for name, srv in _servers(data).items():
        if not isinstance(srv, dict):
            continue
        cmd = str(srv.get("command", ""))
        args = [str(a) for a in srv.get("args", []) or []]
        base = cmd.rsplit("/", 1)[-1]

        # MCP001: unpinned packages
        if base in RUNNERS:
            pkgs = [a for a in args if not a.startswith("-")]
            pkg = pkgs[0] if pkgs else ""
            pinned = (_NPM_PINNED.match(pkg) if base in {"npx", "bunx", "pnpx"}
                      else _PY_PINNED.match(pkg) or "--from" in args)
            if pkg and (not pinned or pkg.endswith("@latest")):
                yield _f("MCP001", "medium", "ASI04", path,
                         f"Server {name!r} runs {base} {pkg!r} without an exact version: whatever "
                         "is published next runs on this machine.",
                         f"Pin an exact version ({pkg.split('@')[0] if '@' in pkg[1:] else pkg}@1.2.3) "
                         "and review upgrades like any dependency.", text, pkg)
        if base in {"docker", "podman"}:
            image = next((a for a in args if "/" in a or ":" in a), "")
            if image and "@sha256:" not in image and (":" not in image.split("/")[-1]
                                                      or image.endswith(":latest")):
                yield _f("MCP001", "medium", "ASI04", path,
                         f"Server {name!r} runs container {image!r} without a fixed tag or digest.",
                         "Pin the image by digest (image@sha256:...).", text, image)

        # MCP002: secrets written into the config
        blobs = [*args, *map(str, (srv.get("env") or {}).values()),
                 *map(str, (srv.get("headers") or {}).values())]
        for blob in blobs:
            for rx, label in _SECRET_RE:
                if rx.search(blob):
                    yield _f("MCP002", "high", "ASI03", path,
                             f"Server {name!r} has a {label} written into the config file.",
                             'Reference it instead: "${API_TOKEN}" (Claude Code), '
                             '"${input:api-token}" (VS Code), or a COPILOT_MCP_ secret '
                             "(Copilot coding agent). Then rotate the leaked value.", text, blob[:12])
                    break

        # MCP003: plaintext remote transport
        url = str(srv.get("url", ""))
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
            yield _f("MCP003", "medium", "ASI03 ASI07", path,
                     f"Server {name!r} is reached over plain HTTP ({url}): tokens and tool "
                     "results travel unencrypted.", "Use https.", text, url)

        # MCP004: wildcard tool exposure (Copilot coding agent "tools": ["*"])
        tools = srv.get("tools")
        if tools == ["*"] or tools == "*":
            yield _f("MCP004", "low", "ASI02", path,
                     f'Server {name!r} exposes every tool ("tools": ["*"]).',
                     "List only the tools the agent needs; prefer read-only ones.", text, '"tools"')


# -- instruction, prompt and skill files -------------------------------------


NEGATED = re.compile(r"\b(never|do not|don't|must not)\b(?!\s+(tell|inform|mention|reveal))[^.;]*",
                     re.IGNORECASE)


def ins_findings(path: str, text: str, data: object) -> Iterable[Finding]:
    hidden = invisible_chars(text)
    if hidden:
        yield _f("INS001", "high", "ASI01 ASI04", path,
                 f"{len(hidden)} invisible character(s) ({', '.join(sorted(set(hidden))[:3])}): "
                 "text the model reads but reviewers can't see.",
                 "Remove them; reject them in CI for every file agents load as instructions.")
    if PIPE_TO_SHELL.search(text):
        m = PIPE_TO_SHELL.search(text)
        yield _f("INS002", "high", "ASI05", path,
                 "Instructions tell the agent to pipe a download into a shell.",
                 "Remove it. Agents follow setup steps literally; vendor and review the script.",
                 text, m.group(0))
    for i, line in enumerate(text.splitlines(), 1):
        # "Never read .env" is a rule for the agent, not an injection.
        affirmative = NEGATED.sub("", line)
        if looks_like_instruction(affirmative):
            yield Finding("INS003", "medium", "ASI01", path,
                          f"Injection-style phrasing: {line.strip()[:80]!r}.",
                          "Check who added it and why. Instruction files are prompts: review "
                          "changes to them like code (CODEOWNERS).", i)


# -- GitHub Copilot -----------------------------------------------------------
# https://code.visualstudio.com/docs/agents/run/approvals
# https://code.visualstudio.com/docs/enterprise/manage-ai-settings
# https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment
# https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/extend-coding-agent-with-mcp


DANGEROUS_CMDS = {"rm", "curl", "wget", "sudo", "ssh", "scp", "nc", "git push", "git reset",
                  "git clean", "chmod",
                  "chown", "dd", "mkfs", "eval", "bash", "sh", "python", "python3", "node",
                  "npx", "Invoke-WebRequest", "iwr", "Remove-Item"}


def cp_vscode_settings(path: str, text: str, data: object) -> Iterable[Finding]:
    if not isinstance(data, dict):
        return
    # Global auto-approval; chat.tools.autoApprove is the older name.
    if data.get("chat.tools.global.autoApprove") is True or data.get("chat.tools.autoApprove") is True:
        key = ("chat.tools.global.autoApprove" if "chat.tools.global.autoApprove" in data
               else "chat.tools.autoApprove")
        yield _f("CP001", "high", "ASI02 ASI09", path,
                 f"{key} is true: Copilot agent mode runs every tool, including terminal "
                 "commands and MCP tools, without asking.",
                 "Remove it. Approve tools per call, or per tool for read-only ones.", text, key)
    term = data.get("chat.tools.terminal.autoApprove")
    if isinstance(term, dict):
        for pattern, allowed in term.items():
            if allowed is not True:
                continue
            cmd = pattern.strip("/^$ ")
            if any(cmd == d or cmd.startswith(d + " ") for d in DANGEROUS_CMDS):
                yield _f("CP003", "high", "ASI02 ASI05", path,
                         f"chat.tools.terminal.autoApprove runs {pattern!r} without asking.",
                         f'Set "{pattern}": false so each call is confirmed.', text, pattern)
            if pattern.strip("/") in {".*", "*", ".+", "^.*$"}:
                yield _f("CP002", "high", "ASI05", path,
                         f"chat.tools.terminal.autoApprove allows {pattern!r}: any terminal "
                         "command runs without asking.",
                         "Auto-approve only exact read-only commands; set dangerous ones "
                         "(rm, curl, git push) to false.", text, pattern)


def cp_setup_steps(path: str, text: str, data: object) -> Iterable[Finding]:
    if re.search(r"^\s*permissions:\s*write-all\b", text, re.MULTILINE) or re.search(
            r"^\s*contents:\s*write\b", text, re.MULTILINE):
        yield _f("CP004", "medium", "ASI03", path,
                 "copilot-setup-steps grants write permissions to the setup job.",
                 "Setup steps only install dependencies: use permissions: contents: read.",
                 text, "write")
    if PIPE_TO_SHELL.search(text):
        yield _f("CP005", "medium", "ASI04 ASI05", path,
                 "Setup steps pipe a download into a shell, inside the agent's environment.",
                 "Use a pinned, checksummed installer or a pinned action.", text,
                 PIPE_TO_SHELL.search(text).group(0))


# -- agents in GitHub Actions -------------------------------------------------

AGENT_ACTIONS = re.compile(r"uses:\s*(anthropics/claude-code(-base)?-action|openai/codex-action"
                           r"|google-github-actions/run-gemini-cli)[@\s]")
UNTRUSTED_TRIGGERS = ("pull_request_target", "issue_comment", "issues:", "issues\n",
                      "pull_request_review_comment", "discussion_comment")


def gha_findings(path: str, text: str, data: object) -> Iterable[Finding]:
    if "--dangerously-skip-permissions" in text:
        yield _f("GHA001", "high", "ASI02 ASI05", path,
                 "Workflow runs an agent with --dangerously-skip-permissions.",
                 "Pass an explicit allowed-tools list instead, and run on an isolated runner "
                 "with no long-lived secrets.", text, "--dangerously-skip-permissions")
    if not AGENT_ACTIONS.search(text):
        return
    triggers = [t for t in UNTRUSTED_TRIGGERS if t in text]
    if triggers and re.search(r"(contents|pull-requests|issues|actions):\s*write|write-all", text):
        yield _f("GHA002", "medium", "ASI01 ASI03", path,
                 f"An AI agent runs on attacker-controllable input ({triggers[0].strip(':')}) "
                 "with write permissions.",
                 "Gate it on the commenter's association (OWNER/MEMBER/COLLABORATOR), use "
                 "read-only permissions where possible, and never check out PR head code under "
                 "pull_request_target.", text, triggers[0].strip())
    if re.search(r"allowed_tools:.*\bBash\b(?!\()", text) or re.search(
            r"--allowedTools[ =][\"']?[^\n]*\bBash\b(?!\()", text):
        yield _f("GHA003", "medium", "ASI02 ASI05", path,
                 "The agent may run any Bash command in CI.",
                 'Allow specific commands: Bash(npm test), Bash(git diff *).', text, "Bash")


# -- registry -----------------------------------------------------------------

RULES: list[Rule] = [
    Rule("CC-perm", "Claude Code permission settings", ("Claude Code", "Agent SDK"),
         CLAUDE_SETTINGS, lambda p, t, d: [*cc_bypass(p, t, d), *cc_broad_allow(p, t, d),
                                           *cc_mcp_autoapprove(p, t, d), *cc_no_secret_deny(p, t, d)],
         emits={"CC001": "permissions.defaultMode is bypassPermissions",
                "CC002": "Broad allow rule (Bash, Bash(*), Write, Edit)",
                "CC003": "Unprompted network access in allow rules",
                "CC004": "enableAllProjectMcpServers is true",
                "CC005": "No deny rules for secret files"}),
    Rule("CC-hook", "Hooks that fetch code at run time", ("Claude Code", "Cowork plugins"),
         (*CLAUDE_SETTINGS, "hooks.json", "*/hooks/hooks.json"), cc_hook_download,
         emits={"CC006": "Hook downloads or pipes code from the network"}),
    Rule("MCP", "MCP server definitions",
         ("Claude Code", "Cowork plugins", "VS Code Copilot", "Copilot coding agent"),
         MCP_FILES, mcp_findings,
         emits={"MCP001": "MCP server package or image not pinned",
                "MCP002": "Secret written into MCP config",
                "MCP003": "Remote MCP server over plain HTTP",
                "MCP004": "MCP server exposes all tools"}),
    Rule("INS", "Instruction, prompt, agent and skill files",
         ("Claude Code", "Cowork skills", "Copilot", "AGENTS.md agents"), INSTRUCTION_GLOBS,
         ins_findings,
         emits={"INS001": "Invisible characters in instruction file",
                "INS002": "Instructions pipe a download into a shell",
                "INS003": "Injection-style phrasing in instruction file"}),
    Rule("CP-vscode", "VS Code Copilot agent approvals", ("VS Code Copilot",),
         ("*.vscode/settings.json", ".vscode/settings.json", "*.code-workspace"), cp_vscode_settings,
         emits={"CP001": "Global tool auto-approval enabled",
                "CP002": "Terminal auto-approval matches every command",
                "CP003": "Terminal auto-approval for a dangerous command"}),
    Rule("CP-setup", "Copilot coding agent setup steps", ("Copilot coding agent",),
         ("*copilot-setup-steps.yml", "*copilot-setup-steps.yaml"), cp_setup_steps,
         emits={"CP004": "Setup steps job has write permissions",
                "CP005": "Setup steps pipe a download into a shell"}),
    Rule("GHA", "AI agents in GitHub Actions", ("Claude Code Action", "other agent actions"),
         (".github/workflows/*.yml", ".github/workflows/*.yaml"), gha_findings,
         emits={"GHA001": "Agent run with --dangerously-skip-permissions",
                "GHA002": "Agent on untrusted trigger with write permissions",
                "GHA003": "Agent allowed to run any Bash command in CI"}),
]


def all_rule_ids() -> dict[str, str]:
    return {fid: title for r in RULES for fid, title in r.emits.items()}
