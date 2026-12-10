# ASI08: Cascading Failures

!!! danger "Summary"
    In connected agent systems, one fault (a hallucination, a poisoned input,
    a misconfigured tool, a compromised agent) spreads. Agents trust each
    other's outputs, fan work out and retry automatically, so a small error
    can become a system-wide incident faster than people can react.

**Lab:** [Camp 5: Multi-Agent Ridge](../camps/camp-5-multi-agent.md) (`cascading_fanout`, `amount_inflation`), advanced: [Camp 8](../advanced/camp-8-death-zone.md) (`budget_evasion_via_helpers`)

## Threat mechanics

- **Error propagation:** a wrong value from upstream is taken as fact by every
  downstream agent.
- **Amplification:** fan-out, recursion and retries multiply work and side effects.
- **Feedback loops:** agents trigger each other in cycles.
- **Shared dependencies:** one poisoned tool or memory feeds many agents.
- **Automation speed:** damage builds up before a human notices.

## Controls

- **Circuit breakers:** trip on error rates, anomalies or budget overruns, then stop.
- **Limits:** maximum fan-out, recursion depth, turns, cost and wall-clock time
  per workflow.
- **Validation at every boundary:** each agent checks its inputs (ranges,
  schemas, cross-checks against the system of record).
- **Bulkheads:** separate agent pools and credentials so one failure can't
  reach everything.
- **Idempotency** and **rollback** for side effects; stage high-impact changes.
- **Human checkpoints** on transitions that amplify impact.
- **Chaos testing:** inject faults on purpose and watch how they spread.

## With Claude

- Set `max_turns` (Agent SDK) and per-session budgets. Task budgets on the
  Claude API let the model pace itself within a token ceiling.
- Cap how many subagents an orchestrator may spawn, and how deep.
- Make tools idempotent so a retry doesn't run a side effect twice.

## Detect

- Sudden spikes in calls, cost or messages per workflow
- The same error appearing across several agents within seconds
- Recursion depth or fan-out approaching configured limits

## Review checklist

- [ ] Are there limits on fan-out, depth, turns, cost and time?
- [ ] Do circuit breakers stop the system, rather than just log?
- [ ] Does each agent validate its inputs against a system of record?
- [ ] Are side effects idempotent and reversible?

## References

- [OWASP ASI08 Cascading Failures](https://genai.owasp.org/agentic-applications-2026/asi08-cascading-failures/)
