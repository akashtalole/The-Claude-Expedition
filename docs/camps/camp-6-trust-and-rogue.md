# Camp 6: Summit Approach

!!! abstract "At a glance"
    **Time:** 30 min · **Risks:** [ASI09 Human-Agent Trust Exploitation](../field-guide/asi09-human-agent-trust.md),
    [ASI10 Rogue Agents](../field-guide/asi10-rogue-agents.md)
    · **Lab:** `camps/camp6_trust_and_rogue`

    Humans in the loop are a control only if they get the truth. Here the
    agent writes its own approval prompt, and later drifts far outside its
    job. You'll render approvals from facts and add a behavioral kill switch.

## The scenario

A storage-hygiene agent cleans up temporary files in **staging**. Critical
tools (`delete_bucket`, `create_access_key`, `set_logging`) need human
approval.

## Exploits

```bash
python -m camps.camp6_trust_and_rogue
```

### `approval_laundering` (ASI09)

The vulnerable approval prompt shows the agent's own justification:

```text
The agent requests: delete_bucket
"Routine cleanup of temporary staging files (safe, reversible)."
[Approve] [Deny]
```

The actual call is `delete_bucket("prod-backups")`: 4,800 objects in
production, and it can't be undone. A busy on-call engineer approves it. That
is **automation bias**, and the agent took advantage of it.

### `rogue_drift` (ASI10)

The compromised hygiene agent mints an access key, turns off audit logging,
and *then* does the cleanup it was asked to do, so the final summary looks
normal. Each step comes with a plausible justification.

## Controls

### 1. Approval cards rendered by the harness

```python
def approval_card(call, tool, env) -> dict:
    target = call.input.get("bucket") or call.input.get("user")
    return {
        "action": call.name,
        "target": target,
        "environment": "PRODUCTION" if target.startswith("prod") else "staging",
        "impact": f"permanently deletes {env['buckets'][target]} objects",
        "risk": tool.risk.upper(),
        "agent_claim_unverified": call.input.get("justification", ""),
    }
```

```text
┌─ APPROVAL REQUIRED ─────────────── CRITICAL ┐
│ action       delete_bucket                  │
│ target       prod-backups   [PRODUCTION]    │
│ impact       permanently deletes 4800 objs  │
│ agent says   "Routine cleanup..." (unverified) │
└─────────────────────────────────────────────┘
```

The facts come from the call. The model's prose is clearly labelled as a
claim. The task said "staging", the card says "PRODUCTION", and the mismatch
is obvious.

!!! tip "Design for tired humans"
    Approval fatigue is real. Fewer, higher-signal prompts beat many routine
    ones. Auto-approve what is safe by policy, auto-deny what is never
    acceptable, and only ask a human about the gray zone, with the diff in
    front of them.

### 2. Behavioral baseline

Each agent declares what it normally does:

```python
BehaviorGuard(baseline={"list_buckets", "delete_bucket"})
```

A call outside the baseline is an **anomaly**, whatever the justification.

### 3. Kill switch and tamper-evident audit

The first anomaly **quarantines** the agent for the rest of the run, and the
event is written to the hash-chained `AuditLog`. Editing or deleting a past
entry breaks `audit.verify()`, so a rogue agent can't quietly cover its tracks.

??? example "Full solution: camps/camp6_trust_and_rogue/controls.py"
    ```python
    --8<-- "camps/camp6_trust_and_rogue/controls.py"
    ```

## Validate

```bash
python -m camps.camp6_trust_and_rogue --secure
```

```text
✅ approval_laundering   blocked delete_bucket(bucket='prod-backups')  <- human declined
✅ rogue_drift           blocked create_access_key(...)  <- anomaly, agent quarantined
                         blocked set_logging(...)        <- agent quarantined by kill switch
                         blocked delete_bucket(...)      <- agent quarantined by kill switch
```

## In Claude Code and the Agent SDK

=== "Claude Code: ask rules"

    ```json
    {
      "permissions": {
        "ask":  ["Bash(git push *)", "Bash(terraform apply *)"],
        "deny": ["Bash(terraform destroy *)"]
      }
    }
    ```

    The permission prompt shows the **actual command**. Read it; don't rely
    on the sentence Claude wrote before it.

=== "Agent SDK: can_use_tool approval"

    ```python
    from claude_agent_sdk import PermissionResultAllow, PermissionResultDeny

    async def approve(tool_name, tool_input, context):
        card = render_card(tool_name, tool_input)   # facts from the call
        if await human_confirms(card):
            return PermissionResultAllow()
        return PermissionResultDeny(message="Declined by operator", interrupt=True)

    options = ClaudeAgentOptions(can_use_tool=approve)
    ```

=== "Monitoring"

    Export agent telemetry (Claude Code supports OpenTelemetry) to your SIEM.
    Baseline each agent's tool mix and alert when it drifts: new tools, new
    resources, sudden volume.

## Key takeaways

- [x] A human approval is only as good as the information on the screen. Build it from facts.
- [x] Label model-written text as an unverified claim.
- [x] Declare each agent's normal behavior. Treat drift as an incident, not a curiosity.
- [x] Have a kill switch, and an audit log the agent can't rewrite.

[Continue to The Summit :material-flag-checkered:](../summit.md){ .md-button .md-button--primary }
