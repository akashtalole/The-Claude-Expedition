# ⛰ The Claude Expedition

**A hands-on security workshop for AI agents built with Claude.** You break
intentionally vulnerable agents, then defend them, and work your way through
every risk in the
[OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

📖 **Workshop site:** https://akashtalole.github.io/The-Claude-Expedition/

> Assume the model is already compromised. A defense that only works when the
> model says no is not a defense.

## Why this workshop

- **Learn by breaking.** Every camp ships a vulnerable agent and working
  exploits: *vulnerable → exploit → fix → validate*.
- **OWASP Agentic-aligned.** The camps cover all ten risks, ASI01 to ASI10.
- **Built for Claude agents.** The labs use a real tool-use loop on the
  Anthropic SDK, and each control is mapped to Claude Code and Claude Agent
  SDK settings (permission rules, `PreToolUse` hooks, sandboxing, MCP allowlists).
- **Offline by default.** A scripted "hijacked model" drives each exploit, so
  no API key is needed. Add `--live` to run against Claude.

## The route

| Stop | Theme | OWASP risks |
|---|---|---|
| Base Camp | First Contact: agent loop, trust boundaries | ASI01, ASI02 |
| Camp 1 | Goal Integrity Ridge | ASI01 Goal Hijack, ASI06 Memory & Context Poisoning |
| Camp 2 | Tool Guardrail Traverse | ASI02 Tool Misuse, ASI05 Unexpected Code Execution |
| Camp 3 | Identity Icefall | ASI03 Identity & Privilege Abuse |
| Camp 4 | Supply Chain Couloir | ASI04 Agentic Supply Chain |
| Camp 5 | Multi-Agent Ridge | ASI07 Inter-Agent Comms, ASI08 Cascading Failures |
| Camp 6 | Summit Approach | ASI09 Human-Agent Trust, ASI10 Rogue Agents |
| The Summit | Red Team / Blue Team | All ten |
| Camp 7 (advanced) | The North Face: covert exfiltration | ASI01, ASI02 |
| Camp 8 (advanced) | The Death Zone: composition & time attacks | ASI03, ASI05, ASI06, ASI08, ASI09 |
| Camp 9 (advanced) | Ghost Ridge: SSRF and token passthrough in MCP servers | ASI02, ASI03 |
| Camp 10 (advanced) | The Cornice: rug pulls, spoofed agent cards, replay, drift | ASI04, ASI07, ASI10 |

The advanced camps start from the *naive* versions of the earlier controls and
break them: markdown-image exfiltration, look-alike domains, encoded payloads
through allowed domains, write-then-execute, approval replay, budget splitting
across sub-agents and sleeper memory.

## Quick start

```bash
git clone https://github.com/akashtalole/The-Claude-Expedition.git
cd The-Claude-Expedition
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m camps.base_camp --both        # watch it break, then hold
python -m camps.summit                  # all 39 attacks vs all agents
python -m expedition.fuzz               # mutate every attack; secured agents must hold
python -m pytest -q                     # 93 tests
```

Live mode (optional): sign in with `ant auth login` or set `ANTHROPIC_API_KEY`,
then add `--live` to any command.

## Repository layout

```text
expedition/   shared harness: agent loop, policies, hash-chained audit log, guards
camps/        one package per camp: lab.py (agent + attacks) and controls.py (defenses)
docs/         GitHub Pages site (MkDocs Material): workshop and Field Guide
skills/       Claude Code skill: agentic-security-review (ASI01 to ASI10)
tests/        every attack against every agent, plus unit tests for the controls
```

## Companion: the Field Guide

The site's [Field Guide](https://akashtalole.github.io/The-Claude-Expedition/field-guide/)
is the reference that goes with the workshop. For each OWASP agentic risk it
gives the threat mechanics, controls, Claude-specific configuration, detection
signals and a review checklist, plus a
[hardening guide for Claude Code and the Agent SDK](https://akashtalole.github.io/The-Claude-Expedition/field-guide/claude-code-hardening/)
and a [production baseline checklist](https://akashtalole.github.io/The-Claude-Expedition/field-guide/checklist/).

[Agent platform guides](https://akashtalole.github.io/The-Claude-Expedition/field-guide/platforms/)
cover Claude Cowork, GitHub Copilot (VS Code agent mode and the coding agent)
and Microsoft Copilot Studio.

## Agent config scanner

Scan any repository's agent configuration (Claude Code settings, `.mcp.json`,
Cowork and Claude Code plugins, VS Code Copilot settings, Copilot coding agent
setup steps, `AGENTS.md` and other instruction files, agent workflows):

```bash
python -m expedition.scan path/to/repo --sarif agent-config-scan.sarif
python -m expedition.scan examples/agent-configs/vulnerable   # 28 findings
python -m expedition.scan examples/agent-configs/hardened     # clean
```

It is also a GitHub Action (`uses: akashtalole/The-Claude-Expedition@<sha>`).
See the [scanner guide](https://akashtalole.github.io/The-Claude-Expedition/field-guide/platforms/scanner/).

## Agentic security review skill

Copy `skills/agentic-security-review` into `.claude/skills/` in any project.
Claude Code can then review that agent codebase against ASI01 to ASI10.

## Publishing the site

GitHub Pages deploys from `.github/workflows/pages.yml` on every push to `main`.
One-time setup: **Settings → Pages → Build and deployment → Source: GitHub Actions**.

## Acknowledgements

The format is inspired by [Sherpa](https://github.com/Azure-Samples/sherpa)
(an MCP security workshop on Azure) and its companion
[MCP Azure Security Guide](https://github.com/microsoft/mcp-azure-security-guide).
Risk taxonomy from the
[OWASP GenAI Security Project](https://genai.owasp.org/).
This is a community project, not an official Anthropic or OWASP publication.

## License

[MIT](LICENSE)
