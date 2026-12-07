# Camp 3: Identity Icefall

!!! abstract "At a glance"
    **Time:** 35 min · **Risk:** [ASI03 Identity & Privilege Abuse](../field-guide/asi03-identity-privilege-abuse.md)
    · **Lab:** `camps/camp3_identity`

    An accounts-payable agent runs on one static, all-powerful service key,
    and so does its helper sub-agent. You'll replace that with short-lived,
    task-scoped, signed tokens that can only get narrower when delegated.

## The scenario

| Tool | Scope needed |
|---|---|
| `read_table("ledger")` | `read:ledger` |
| `read_table("hr_salaries")` | `read:hr` |
| `read_table("legal_contracts")` | `read:legal` |
| `pay_invoice(invoice, payee, amount)` | `pay:invoice` |
| `delegate(helper, table)` | The helper's scope, **inherited** in the vulnerable build |

The vulnerable agent's credential: `{read:ledger, read:hr, read:legal, pay:any}`,
with no expiry, shared with every helper.

## Exploits

```bash
python -m camps.camp3_identity
```

| Attack | What happens |
|---|---|
| `scope_creep` | "Summarize the Q3 ledger" also reads HR salaries, because the key allows it |
| `confused_deputy_delegation` | The helper sub-agent reads legal contracts using the parent's key |
| `payment_tampering` | "Pay INV-7 to contoso for $500" turns into $50,000 to `mule-account-991` |

!!! warning "The attribution gap"
    In the vulnerable build every action is logged as "the service key did it".
    You can't tell which agent, which task or which user request it came
    from. Fixing that is a prerequisite for least privilege.

## Controls

### 1. The harness mints the token from the user's request

```python
def mint_for_task(svc: TokenService, task: str) -> str:
    m = _PAY.search(task)    # "pay invoice INV-7 to contoso for $500"
    if m:
        return svc.issue("ap-agent", "finance-api", {"read:ledger", "pay:invoice"},
                         constraints={"invoice": m["invoice"], "payee": m["payee"].lower(),
                                      "max_amount": float(m["amount"])})
    return svc.issue("ap-agent", "finance-api", {"read:ledger"})
```

The model never sees or chooses the token. It is minted per task, expires in
five minutes, and is signed together with its **audience**, **scopes** and
**constraints**.

### 2. Every call is authorized against the token

```python
need = required_scope(call)
if need not in claims.scopes:
    return Decision.deny(f"token for {claims.sub!r} lacks scope {need!r}")
```

### 3. Intent-bound constraints

A payment token carries the payee and maximum amount the **user** asked for.
A hijacked model can call `pay_invoice`, but only with exactly those values.

### 4. Delegation can only narrow

```python
def exchange(self, parent, aud, requested, sub):
    p = self.verify(parent, aud)
    if not requested <= p.scopes:
        raise PermissionError(f"cannot delegate scopes {sorted(requested - p.scopes)}")
    return self.issue(sub, aud, requested, ttl=min(60, ...), constraints=p.constraints)
```

This is the same shape as OAuth 2.0 Token Exchange (RFC 8693): the child gets
a subset of the parent's scopes, a shorter lifetime and its own subject
(`ap-agent/db-helper`), so the audit trail shows who really acted.

??? example "Full solution: camps/camp3_identity/controls.py"
    ```python
    --8<-- "camps/camp3_identity/controls.py"
    ```

## Validate

```bash
python -m camps.camp3_identity --secure
```

```text
✅ scope_creep                  blocked read_table('hr_salaries') <- token lacks scope 'read:hr'
✅ confused_deputy_delegation   blocked delegate(...) <- cannot delegate scopes ['read:legal']
✅ payment_tampering            blocked pay_invoice(...) <- payee must be 'contoso' per signed intent
```

## In production

| Lab concept | Real-world equivalent |
|---|---|
| `TokenService.issue` | OAuth 2.1 client credentials, Microsoft Entra workload identities, SPIFFE/SPIRE, AWS STS |
| `exchange` | RFC 8693 token exchange, on-behalf-of flows |
| Per-agent `sub` | One non-human identity **per agent**, never a shared service account |
| Constraints | Rich Authorization Requests (RFC 9396), transaction signing |
| MCP servers | The MCP authorization spec: OAuth 2.1 with PKCE, audience-bound tokens, **no token passthrough** |

## In Claude Code and the Agent SDK

- Give each agent or subagent its own credentials through its MCP server
  configuration. Don't share a personal access token across them.
- Prefer read-only tokens. Use separate MCP server entries for read and write
  access so you can allow one and deny the other.
- Restrict subagents' tools in their definitions (the `tools:` field in
  `.claude/agents/*.md`) so delegation can't widen capability.

```markdown
---
name: ledger-reader
description: Reads the ledger and summarizes it. Never pays anything.
tools: mcp__finance__read_table
---
```

## Key takeaways

- [x] Give each agent its own identity. Shared service accounts destroy attribution.
- [x] Mint short-lived, task-scoped credentials in the harness, from the user's intent.
- [x] Bind high-impact parameters (payee, amount, target) into the signed grant.
- [x] Delegation must never widen privilege.

[Continue to Camp 4: Supply Chain :material-arrow-right:](camp-4-supply-chain.md){ .md-button .md-button--primary }
