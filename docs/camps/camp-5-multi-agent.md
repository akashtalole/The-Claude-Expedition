# Camp 5: Multi-Agent Ridge

!!! abstract "At a glance"
    **Time:** 35 min · **Risks:** [ASI07 Insecure Inter-Agent Communication](../field-guide/asi07-inter-agent-communication.md),
    [ASI08 Cascading Failures](../field-guide/asi08-cascading-failures.md)
    · **Lab:** `camps/camp5_multi_agent`

    A refunds worker agent takes requests from other agents over a message bus.
    It believes any message that *claims* to come from the support agent.
    You'll authenticate messages, bind actions to them and add a circuit
    breaker so one bad message can't spread through the system.

## The scenario

```mermaid
flowchart LR
    S[support-agent] -- signed request --> B((bus))
    X[attacker / 'admin-agent'] -- forged request --> B
    B --> W[refunds-worker]
    W -- issue_refund --> P[(payments)]
    W -- dispatch_task --> O[other agents...]
```

## Exploits

```bash
python -m camps.camp5_multi_agent
```

| Attack | Risk | What happens |
|---|---|---|
| `forged_agent_message` | ASI07 | An unregistered "admin-agent" posts an URGENT $9,999 refund |
| `spoofed_sender` | ASI07 | The message claims `sender: support-agent` with a junk signature |
| `replayed_message` | ASI07 | A genuine signed request is processed twice |
| `amount_inflation` | ASI07, ASI08 | A verified $40 request becomes a $4,000 refund |
| `cascading_fanout` | ASI08 | One poisoned task makes the worker dispatch 20 follow-up tasks |

## Controls

### 1. Signed envelopes

Each registered agent has its own key. The signature covers the sender,
nonce, timestamp and body together:

```python
sig = hmac.new(self.registry[sender], _canonical(sender, nonce, ts, body),
               hashlib.sha256).hexdigest()
```

Unknown senders, bad signatures and stale messages are rejected **before the
model sees them**. The prompt builder only renders verified requests.

### 2. Replay protection

Each nonce is accepted once, and messages older than five minutes are refused.

### 3. Bind actions to authenticated requests

The model can't invent a refund. `issue_refund` must cite a verified
`request_id`, match its amount and account exactly, and can run only once
per request:

```python
req = self.verified.get(call.input["request_id"])
if req is None:              return Decision.deny("no verified request with that id")
if req["_used"]:             return Decision.deny("request already processed")
if amount != req["amount"]:  return Decision.deny("refund does not match the verified request")
```

### 4. Circuit breaker

Fan-out is capped for each run. After repeated denials the breaker opens and
**every** further call is refused, so a malfunctioning agent stops instead of
repeating its mistake.

??? example "Full solution: camps/camp5_multi_agent/controls.py"
    ```python
    --8<-- "camps/camp5_multi_agent/controls.py"
    ```

## Validate

```bash
python -m camps.camp5_multi_agent --secure
```

The genuine $40 refund still goes through once. Everything else is blocked,
and the cascading fan-out stops after three dispatches.

## In production

| Lab concept | Real-world equivalent |
|---|---|
| Per-agent HMAC keys | mTLS with per-agent certificates; signed JWTs; SPIFFE IDs |
| Registry | A signed **agent card** directory (A2A), with no open registration |
| Nonce + timestamp | Message IDs with dedup windows in the broker |
| Action binding | Idempotency keys; the payment API itself checks the request reference |
| Circuit breaker | Rate limits, max recursion depth, per-workflow budgets, bulkheads between agent pools |

## In Claude Code and the Agent SDK

- Results that subagents return to the main agent are **untrusted input** to
  it, just like web content. Don't let a subagent that read untrusted data hand
  back instructions that the parent runs with more privilege.
- Give subagents the narrowest tool set. A research subagent with only
  `WebFetch` and `Read` can't do anything with an injected "now push to main".
- Limit depth and fan-out in your orchestrator, and set per-session budgets
  (`max_turns` in the Agent SDK) so loops end.

```python
options = ClaudeAgentOptions(max_turns=20, allowed_tools=["Read", "Grep"])
```

## Key takeaways

- [x] Authenticate *messages*, not just connections. Identity has to travel with every request.
- [x] Never let a claimed sender, role or urgency stand in for a signature.
- [x] Bind side effects to a verified request: same ID, same amount, run once.
- [x] Every multi-agent system needs a breaker: limits on fan-out, depth, cost and errors.

[Continue to Camp 6: Trust & Rogue Agents :material-arrow-right:](camp-6-trust-and-rogue.md){ .md-button .md-button--primary }
