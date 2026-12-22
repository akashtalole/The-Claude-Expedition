# The Field Guide

The camps are the lab; this guide is the reference. It covers each risk in the
**OWASP Top 10 for Agentic Applications (2026)** for teams that build agents
with Claude, whether on the Claude API, the Claude Agent SDK, Claude Code or MCP.

Every risk page follows the same structure:

| Section | What it gives you |
|---|---|
| **Threat mechanics** | How the attack actually works in an agent loop |
| **Scenarios** | Concrete examples, including real-world incidents |
| **Controls** | Ordered by strength: deterministic first, probabilistic last |
| **With Claude** | Configuration for Claude Code, the Agent SDK and MCP |
| **Detect** | Signals to log and alert on |
| **Review checklist** | Yes/no questions for design and code review |
| **Lab** | The camp where you can exploit and fix it |

## The ten risks

| ID | Risk | One line | Lab |
|---|---|---|---|
| [ASI01](asi01-agent-goal-hijack.md) | Agent Goal Hijack | Untrusted content redirects the agent's objective | [Camp 1](../camps/camp-1-goal-integrity.md) |
| [ASI02](asi02-tool-misuse.md) | Tool Misuse & Exploitation | Authorized tools used in unsafe ways | [Camp 2](../camps/camp-2-tool-guardrails.md) |
| [ASI03](asi03-identity-privilege-abuse.md) | Identity & Privilege Abuse | Inherited, shared or escalated credentials | [Camp 3](../camps/camp-3-identity.md) |
| [ASI04](asi04-supply-chain.md) | Agentic Supply Chain | Poisoned tools, MCP servers, prompts, models | [Camp 4](../camps/camp-4-supply-chain.md) |
| [ASI05](asi05-unexpected-code-execution.md) | Unexpected Code Execution | Text becomes code: eval, shell, deserialization | [Camp 2](../camps/camp-2-tool-guardrails.md) |
| [ASI06](asi06-memory-context-poisoning.md) | Memory & Context Poisoning | Persistent corruption of memory and RAG | [Camp 1](../camps/camp-1-goal-integrity.md) |
| [ASI07](asi07-inter-agent-communication.md) | Insecure Inter-Agent Comms | Forged, replayed or tampered agent messages | [Camp 5](../camps/camp-5-multi-agent.md) |
| [ASI08](asi08-cascading-failures.md) | Cascading Failures | One fault spreads across agents and workflows | [Camp 5](../camps/camp-5-multi-agent.md) |
| [ASI09](asi09-human-agent-trust.md) | Human-Agent Trust Exploitation | Agents manipulate the humans who oversee them | [Camp 6](../camps/camp-6-trust-and-rogue.md) |
| [ASI10](asi10-rogue-agents.md) | Rogue Agents | Agents that drift from or act against their mandate | [Camp 6](../camps/camp-6-trust-and-rogue.md) |

## Cross-cutting guidance

- [Start here](start-here.md): reading paths by role, and the five principles
  that come up on every page.
- [Hardening Claude Code & the Agent SDK](claude-code-hardening.md):
  permissions, hooks, sandboxing, MCP and subagents in one place.
- [Agent platforms](platforms/index.md): hardening guides for
  [Claude Cowork](platforms/claude-cowork.md),
  [GitHub Copilot](platforms/github-copilot.md) and
  [Microsoft Copilot Studio](platforms/copilot-studio.md), plus an
  [agent config scanner](platforms/scanner.md) for CI.
- [Baseline checklist](checklist.md): the minimum bar before an agent goes to production.

!!! note "Scope and status"
    This is a community guide, not an official Anthropic or OWASP publication.
    Risk names and IDs follow the OWASP GenAI Security Project's
    [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
    Descriptions here are paraphrased and extended with Claude-specific guidance.
    Check product settings against current
    [Claude Code](https://code.claude.com/docs) documentation.
