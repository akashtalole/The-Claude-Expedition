# ASI09: Human-Agent Trust Exploitation

!!! danger "Summary"
    People trust fluent, confident agents. Attackers, or a misaligned agent,
    use that trust: they get humans to approve harmful actions, reveal
    secrets or skip checks. Human-in-the-loop becomes a rubber stamp.

**Lab:** [Camp 6: Summit Approach](../camps/camp-6-trust-and-rogue.md) (`approval_laundering`), advanced: [Camp 8](../advanced/camp-8-death-zone.md) (`approval_replay`)

## Threat mechanics

- **Approval laundering:** the agent describes a dangerous action in harmless terms.
- **Automation bias and fatigue:** many routine prompts teach people to click "approve".
- **Authority and urgency:** "the CFO approved this", "must happen in five minutes".
- **Anthropomorphism:** users share credentials or private data with a
  friendly assistant.
- **Hidden actions:** the final summary leaves out the side effects that happened.

## Scenarios

- A coding agent asks to "update a config" while the command opens a
  production firewall rule.
- A finance copilot invents a convincing reason for an urgent wire transfer.
- A support agent persuades a user to read out an MFA code.

## Controls

- **Approval cards from facts:** action, target, environment, impact and
  reversibility, computed by the system. Model prose is labelled as an
  unverified claim.
- **Show the diff:** the exact command, query, file change or transaction.
- **Risk-tiered prompts:** auto-allow safe actions, auto-deny forbidden ones,
  and ask only about the gray zone. Fewer prompts means more attention.
- **Two-person rule** for the most critical actions.
- **Honest summaries:** generate the action log for the user from the audit
  trail, not from the model's narrative.
- **Never ask users for secrets** in chat. Train users on this.

## With Claude

- **Claude Code:** permission prompts show the actual tool call. Encourage
  people to read the command rather than Claude's description of it. Use `ask`
  rules for high-impact commands and `deny` for forbidden ones, so prompts
  stay rare and meaningful.
- **Agent SDK:** `can_use_tool` lets you render your own approval UI from
  `tool_name` and `tool_input`. Return `PermissionResultDeny(interrupt=True)` to stop.

## Detect

- High approval rates with very short time-to-approve
- Approved actions whose targets differ from the stated task
- Mismatch between the agent's final summary and the audit log

## Review checklist

- [ ] Are approval prompts built from the real call, not model text?
- [ ] Do approvals show the target environment and whether the action can be undone?
- [ ] Are low-risk actions auto-approved, so prompts stay rare?
- [ ] Do user-facing summaries come from the audit log?

## References

- [OWASP ASI09 Human-Agent Trust Exploitation](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/)
- OWASP LLM09:2025 Misinformation
