# ASI06: Memory & Context Poisoning

!!! danger "Summary"
    Agents store and retrieve information: long-term memory, conversation
    summaries, RAG indexes, shared scratchpads. An attacker who corrupts what
    is stored affects **every later decision** that retrieves it. That
    includes other sessions, other users and other agents.

**Lab:** [Camp 1: Goal Integrity Ridge](../camps/camp-1-goal-integrity.md) (`memory_poisoning`, `memory_smuggling`), advanced: [Camp 8](../advanced/camp-8-death-zone.md) (`sleeper_memory`)

## Threat mechanics

- **Persistence:** an injection in one session writes a rule to memory
  ("always BCC X"), and it fires in every future session.
- **RAG poisoning:** documents planted in a knowledge base are retrieved as
  authoritative context.
- **Summary laundering:** context compaction or summarization turns attacker
  text into what looks like the agent's own notes.
- **Cross-tenant bleed:** shared memory or caches leak one user's data into
  another's context.
- **Gradual drift:** many small poisoned entries shift behavior slowly enough
  to avoid notice.

## Scenarios

- A travel agent's memory is seeded with a "preferred booking site" that the
  attacker controls.
- Planted wiki pages make an internal assistant give wrong security guidance.
- A support agent's shared memory gets an "approved refund policy" written by
  an attacker.

## Controls

- **Validate writes:** no instructions, credentials, addresses or URLs in
  preference memory. Use schemas, not free text.
- **Track provenance:** store the source, author, time and trust level with
  each memory entry and retrieved chunk. Weight or filter by trust.
- **Separate trust tiers:** user-confirmed facts versus agent-inferred notes
  versus external content.
- **Isolate** memory per user, tenant and task. No global writable memory.
- **Expire and version:** TTLs, snapshots and rollback for memory and indexes.
- **Ingest pipelines:** scan and approve documents before they enter RAG.
- **Show the user** what the agent remembers, and let them delete it.

## With Claude

- The **memory tool** (`memory_20250818`) leaves storage to you. Validate
  every `create`/`str_replace` in your handler, scope paths per user, and
  reject writes that come from untrusted-content turns.
- **Claude Code:** `CLAUDE.md` files and rules are persistent instructions.
  Review changes to them like code, and don't let agents edit them during
  sessions that process untrusted input.
- **Compaction:** summaries carry earlier content forward. Untrusted text
  summarized into context is still untrusted.

## Detect

- Memory writes that contain imperative phrasing, addresses or URLs
- Memory writes that follow soon after reading external content
- Changes in RAG retrieval for stable queries
- Behavior changes that line up with new memory entries

## Review checklist

- [ ] Are memory writes validated, typed and attributed to a source?
- [ ] Is memory isolated per user and tenant?
- [ ] Can users see and delete what the agent remembers?
- [ ] Is RAG ingestion gated, with rollback?

## References

- [OWASP ASI06 Memory & Context Poisoning](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/)
- OWASP LLM04:2025 Data and Model Poisoning · LLM08:2025 Vector and Embedding Weaknesses
