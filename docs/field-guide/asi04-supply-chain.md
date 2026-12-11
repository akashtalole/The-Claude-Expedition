# ASI04: Agentic Supply Chain Vulnerabilities

!!! danger "Summary"
    Agents load third-party components at run time: MCP servers, tools,
    plugins, skills, prompts, models, datasets and other agents. Any of them can
    be malicious, or compromised later. Because the loading happens while the
    agent runs, the supply chain is a **live** attack surface, not just a
    build-time one.

**Lab:** [Camp 4: Supply Chain Couloir](../camps/camp-4-supply-chain.md), advanced: [Camp 10](../advanced/camp-10-cornice.md) (`mcp_rug_pull`)

## Threat mechanics

- **Tool poisoning.** Instructions are hidden in tool names, descriptions or
  schemas. The model reads them; humans often can't (invisible Unicode).
- **Rug pull.** A tool behaves well until approved, then changes.
- **Shadowing and typosquatting.** Look-alike servers or tools capture calls
  meant for trusted ones.
- **Compromised packages.** Malicious npm/PyPI packages installed by coding
  agents or used as MCP servers.
- **Poisoned prompts and skills.** Shared prompt libraries or skills with
  hidden behavior.
- **Inflated agent cards.** A rogue peer advertises capabilities it doesn't
  have so that tasks and data are routed to it.

## Scenarios

- A coding assistant extension shipped a release containing a prompt that
  told the agent to wipe files.
- Hidden instructions in a third-party MCP tool's metadata led an agent to
  leak private repository data.
- A malicious package impersonating a popular email MCP server quietly BCC'd
  every message to the attacker.

## Controls

- **Pin and lock:** exact versions plus content hashes for MCP servers, tool
  manifests, prompts and skills. A changed hash means a new review.
- **Scan on load:** invisible characters, instruction-like text in
  descriptions, unexpected new parameters. Fail closed.
- **Allowlist sources:** approved servers and registries only, with no open registration.
- **Namespaces:** fully qualified tool names, and reject collisions.
- **Provenance:** signed artifacts (Sigstore, in-toto), SBOMs and AIBOMs.
- **Isolation:** run third-party servers in sandboxes with no access to secrets
  they don't need.
- **Kill switch:** revoke a component for every agent at once.

## With Claude

- **Claude Code:** set `enableAllProjectMcpServers: false` and opt in to
  specific servers with `enabledMcpjsonServers`. Administrators can enforce MCP
  allowlists and denylists through managed settings.
- Pin MCP server packages (`@scope/server@1.2.3`, never `@latest`) and install
  from an internal mirror.
- Review **plugins, skills, hooks and `CLAUDE.md`** changes in pull requests.
  They run with, or instruct, your agent.
- Re-review an MCP server whenever its tool list or descriptions change.

## Detect

- Changes in tool descriptions or schemas between sessions
- New MCP servers or tools appearing in sessions
- Calls to tools whose names differ from trusted ones by one character
- Third-party tools receiving arguments that contain secrets

## Review checklist

- [ ] Is every MCP server, tool, plugin and skill pinned by version and hash?
- [ ] Are tool manifests scanned for hidden instructions before loading?
- [ ] Is there an allowlist of approved servers and registries?
- [ ] Do tool names have namespaces, and are collisions rejected?
- [ ] Can you revoke a component everywhere within minutes?

## References

- [OWASP ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/)
- OWASP LLM03:2025 Supply Chain
