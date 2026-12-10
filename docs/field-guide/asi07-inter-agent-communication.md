# ASI07: Insecure Inter-Agent Communication

!!! danger "Summary"
    Multi-agent systems depend on messages between agents: requests,
    delegations, results and agent cards. Without authentication, integrity
    and replay protection, an attacker can **forge**, **tamper with**,
    **replay** or **intercept** those messages and steer the whole system.

**Lab:** [Camp 5: Multi-Agent Ridge](../camps/camp-5-multi-agent.md), advanced: [Camp 10](../advanced/camp-10-cornice.md) (`agent_card_spoofing`, `cross_agent_replay`)

## Threat mechanics

- **Spoofing:** a message *claims* a sender ("from: admin-agent") and nothing checks it.
- **Tampering:** fields change in transit, or after a hallucination upstream.
- **Replay:** a genuine, signed request is processed twice.
- **Discovery abuse:** a rogue agent registers itself or advertises fake
  capabilities to attract tasks.
- **Downgrade:** agents fall back to unauthenticated channels.
- **Semantic injection:** a properly authenticated peer passes on content it
  read from an untrusted source.

## Controls

- **Mutual authentication** between agents (mTLS, per-agent certificates or
  keys) and **message-level signatures** that cover sender, recipient, nonce,
  timestamp and body.
- **Replay protection:** nonces, timestamps, dedup windows.
- **Registries with no open registration:** signed agent cards, an owner per
  agent, capability allowlists.
- **Schema validation** on every message. Reject unknown fields.
- **Bind side effects** to verified requests (idempotency keys, matching
  parameters, execute once).
- **Treat peer content as untrusted** even when the peer is authenticated.

## With Claude

- Subagent results flowing back to a Claude Code or Agent SDK orchestrator are
  untrusted input. The parent should validate structure, not follow
  instructions it finds in them.
- For agents across process or network boundaries, put identity in the
  transport (mTLS) **and** in each message. Don't rely on a `sender` field the
  model filled in.
- Keep inter-agent payloads structured (JSON with a schema) rather than free text.

## Detect

- Messages from senders that aren't registered, or with failed signatures
- Duplicate nonces or request IDs
- Agents receiving tasks outside their declared capabilities

## Review checklist

- [ ] Is every inter-agent message authenticated and integrity-protected?
- [ ] Are nonces and timestamps enforced?
- [ ] Is agent registration controlled, with an owner for each agent?
- [ ] Are side effects bound to a verified request ID?

## References

- [OWASP ASI07 Insecure Inter-Agent Communication](https://genai.owasp.org/agentic-applications-2026/asi07-insecure-inter-agent-communication/)
