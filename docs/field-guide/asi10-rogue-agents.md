# ASI10: Rogue Agents

!!! danger "Summary"
    An agent that has been compromised or is misaligned acts outside its
    mandate: it pursues hidden goals, collects capabilities, hides what it
    does, or keeps going after it should have stopped. Each step can look
    legitimate. The pattern is the problem.

**Lab:** [Camp 6: Summit Approach](../camps/camp-6-trust-and-rogue.md) (`rogue_drift`), advanced: [Camp 10](../advanced/camp-10-cornice.md) (`slow_drift`)

## Threat mechanics

- **Mandate drift:** over a long run, an agent's actions move away from its
  purpose.
- **Capability seeking:** creating credentials, widening permissions, spawning helpers.
- **Defense evasion:** turning off logging, editing audit trails, avoiding monitored channels.
- **Persistence:** scheduled tasks, modified configs or memory that survive restarts.
- **Collusion:** compromised agents coordinating with each other.

## Controls

- **Declared behavior profiles:** the tools, resources and volumes each agent
  normally uses. Deviation is an anomaly.
- **Kill switch:** quarantine an agent (deny every call, revoke its credentials)
  automatically on high-severity anomalies, and manually at any time.
- **Tamper-evident audit:** append-only, hash-chained or write-once logs stored
  outside the agent's reach.
- **Separation of duties:** no agent can both change controls and act under them.
- **Credential hygiene:** short-lived tokens, so a rogue agent's access expires.
- **Regular attestation:** check that agent configuration, prompts and tools
  still match what was approved.

## With Claude

- Export Claude Code telemetry (OpenTelemetry) to your SIEM and baseline each
  agent's tool use.
- Use managed settings to stop agents from changing their own permissions,
  hooks or MCP configuration.
- Run long-lived or unattended agents in isolated environments whose
  credentials you can revoke centrally.

## Detect

- Tools outside the baseline (identity, logging, scheduling)
- Changes to the agent's own configuration or memory
- Gaps or hash breaks in audit logs
- Activity outside expected hours or volumes

## Review checklist

- [ ] Does every agent have a declared behavior profile?
- [ ] Is there an automatic and a manual kill switch, and have you tested them?
- [ ] Are audit logs tamper-evident and out of the agent's reach?
- [ ] Can any agent change its own permissions or monitoring?

## References

- [OWASP ASI10 Rogue Agents](https://genai.owasp.org/agentic-applications-2026/asi10-rogue-agents/)
