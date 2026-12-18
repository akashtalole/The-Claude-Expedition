---
hide:
  - navigation
  - toc
---

<div class="ce-hero" markdown>
<div class="ce-eyebrow">Agentic AI Security Workshop</div>

# The Claude Expedition

You'll climb from a basic agent to one that holds up against every risk in the
**OWASP Top 10 for Agentic Applications (2026)**. Along the way you break
intentionally vulnerable Claude agents and then fix them.

[Begin the journey :material-arrow-right:](base-camp.md){ .md-button .md-button--primary }
[Prerequisites](prerequisites.md){ .md-button }
[Field Guide](field-guide/index.md){ .md-button }
</div>

## Why this workshop

<div class="ce-cards" markdown>
<div class="ce-card" markdown>
### :material-hammer-wrench: Learn by breaking
Every camp ships a vulnerable agent and working exploits. You watch the
breach, add the control, then rerun the same exploit to prove the fix:
**vulnerable → exploit → fix → validate**.
</div>
<div class="ce-card" markdown>
### :material-shield-check: OWASP Agentic-aligned
The camps cover all ten risks from **ASI01 Agent Goal Hijack** to **ASI10
Rogue Agents**. Each camp links to a page in the companion
[Field Guide](field-guide/index.md).
</div>
<div class="ce-card" markdown>
### :material-robot-outline: Built for Claude agents
The labs use a real tool-use loop on the Anthropic SDK. Each control is also
mapped to its equivalent in **Claude Code** and the **Claude Agent SDK**:
permission rules, `PreToolUse` hooks, sandboxing and MCP allowlists.
</div>
<div class="ce-card" markdown>
### :material-lan-disconnect: Offline by default
A scripted "hijacked model" drives each exploit, so no API key is needed and
results are deterministic. Add `--live` to rerun everything against Claude.
</div>
</div>

## The route

<div class="ce-route" markdown>
![Expedition route](assets/route.svg)
</div>

| Stop | Theme | OWASP risks | You will build |
|---|---|---|---|
| [Base Camp](base-camp.md) | First Contact | ASI01, ASI02 | Your first agent loop, a threat model, a workspace jail |
| [Camp 1](camps/camp-1-goal-integrity.md) | Goal Integrity Ridge | **ASI01**, **ASI06** | Spotlighting, intent lock, recipient allowlist, memory guard |
| [Camp 2](camps/camp-2-tool-guardrails.md) | Tool Guardrail Traverse | **ASI02**, **ASI05** | Command allowlist, AST calculator, dry-run approvals, egress allowlist, budgets |
| [Camp 3](camps/camp-3-identity.md) | Identity Icefall | **ASI03** | Task-scoped signed tokens, per-call authorization, downscoped delegation |
| [Camp 4](camps/camp-4-supply-chain.md) | Supply Chain Couloir | **ASI04** | Tool lockfile, manifest scanner, namespace allowlist |
| [Camp 5](camps/camp-5-multi-agent.md) | Multi-Agent Ridge | **ASI07**, **ASI08** | Signed agent messages, replay protection, action binding, circuit breaker |
| [Camp 6](camps/camp-6-trust-and-rogue.md) | Summit Approach | **ASI09**, **ASI10** | Harness-rendered approval cards, behavior baselines, kill switch |
| [The Summit](summit.md) | Red Team / Blue Team | All ten | A scoreboard that doubles as a CI gate |
| [Camp 7](advanced/camp-7-north-face.md) :material-alert-decagram: | The North Face (advanced) | ASI01, ASI02 | Output sanitizer, strict address parsing, information-flow control |
| [Camp 8](advanced/camp-8-death-zone.md) :material-alert-decagram: | The Death Zone (advanced) | ASI03, ASI05, ASI06, ASI08, ASI09 | Write-xor-execute, argument-bound approvals, tree-wide budgets, typed memory |
| [Camp 9](advanced/camp-9-ghost-ridge.md) :material-alert-decagram: | Ghost Ridge (advanced) | ASI02, ASI03 | SSRF-safe fetching, token exchange, audience validation |
| [Camp 10](advanced/camp-10-cornice.md) :material-alert-decagram: | The Cornice (advanced) | ASI04, ASI07, ASI10 | Hash-pinned tools re-verified on change, pinned peer keys, audience-bound messages, kill switch |

The two [Advanced Routes](advanced/index.md) start with the naive versions of
the earlier camps' controls already in place, and break them with covert
channels, multi-step composition and stale decisions.

## How each camp works

```mermaid
flowchart LR
    A[Deploy the vulnerable agent] --> B[Run the exploits]
    B --> C[Read the breach in the audit trail]
    C --> D[Add the controls]
    D --> E[Rerun the same exploits]
    E -->|all defended| F[Next camp]
    E -->|breach| D
```

```bash
python -m camps.camp1_goal_integrity           # vulnerable: watch it break
python -m camps.camp1_goal_integrity --secure  # with controls: watch it hold
python -m camps.camp1_goal_integrity --both    # side by side
```

## The one idea to take home

!!! quote "Assume the model is already compromised"
    Each exploit here runs against a model that does whatever the attacker
    wants. A defense that only works when Claude says no is not a defense.
    The controls in this workshop sit in the **harness**: code that sees every
    tool call before it runs and can say no deterministically. Claude's own
    judgment is a valuable extra layer, but it is never the only one.

## Companion resources

- **[The Field Guide](field-guide/index.md)**: reference pages for each
  OWASP agentic risk, with threat mechanics, controls, Claude-specific
  configuration and a review checklist. The workshop is the lab; the guide is
  the manual.
- **[Agent platforms](field-guide/platforms/index.md)**: hardening guides for
  Claude Cowork, GitHub Copilot and Microsoft Copilot Studio, and an
  [agent config scanner](field-guide/platforms/scanner.md) you can run in CI.
- **[Agentic security review skill](https://github.com/akashtalole/The-Claude-Expedition/tree/main/skills/agentic-security-review)**:
  a Claude Code skill that reviews an agent codebase against the same ten
  risks.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Inspired by the format of [Sherpa](https://azure-samples.github.io/sherpa/)
  (MCP security on Azure) and its companion
  [MCP Azure Security Guide](https://microsoft.github.io/mcp-azure-security-guide/).

<p class="ce-quote">The mountain doesn't care how clever your prompt is. Let's begin the ascent.</p>
