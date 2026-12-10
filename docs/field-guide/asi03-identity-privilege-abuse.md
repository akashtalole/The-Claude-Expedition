# ASI03: Identity & Privilege Abuse

!!! danger "Summary"
    Agents inherit user credentials, share service accounts, cache sessions and
    delegate to other agents. Attackers use these to escalate privilege. The
    root cause is the **attribution gap**: agents often have no distinct,
    governed identity, so real least privilege is impossible.

**Lab:** [Camp 3: Identity Icefall](../camps/camp-3-identity.md), advanced: [Camp 8](../advanced/camp-8-death-zone.md) (`approval_replay`), [Camp 9](../advanced/camp-9-ghost-ridge.md) (`token_passthrough`)

## Threat mechanics

- **Inherited privilege.** The agent acts with the user's full permissions
  rather than the subset the task needs.
- **Transitive delegation.** A parent passes its whole credential to a
  sub-agent, which can be steered separately (the confused deputy).
- **Session reuse.** Cached tokens, SSH sessions or cookies from one task are
  reused by another.
- **Stale authorization.** An approval or limit is checked once, and then
  used after it was revoked or reduced.
- **Impersonation.** A fake "admin helper" agent with a forged identity
  receives privileged work.

## Scenarios

- A finance agent hands all its permissions to a "DB query" helper, and an
  injected query reads HR and legal data.
- A non-admin user reuses an admin agent's cached SSH session.
- A helper agent completes a device-code phishing login for an attacker.
- A purchase approved under an old spending limit runs after the limit was cut.

## Controls

- **One identity per agent**, managed as a non-human identity with an owner,
  a lifecycle and access reviews.
- **Task-scoped, short-lived tokens** minted by the harness from user intent.
- **Audience-bound tokens:** a token for API A is rejected by API B.
  No token passthrough to downstream services.
- **Per-action authorization** at the resource, checked on every call.
- **Intent binding:** sign high-impact parameters (payee, amount, target) into the grant.
- **Downscoped delegation** (OAuth token exchange, RFC 8693): children get a
  subset of scopes, a shorter TTL and their own subject.
- **Isolate sessions and memory** between tasks and users.

## With Claude

- **MCP authorization:** use OAuth 2.1 with PKCE, validate audience and
  issuer, and never forward the client's token to upstream APIs.
- **Claude Code / Agent SDK:** give each MCP server its own least-privilege
  credential. Prefer read-only tokens. Keep separate read and write servers so
  permission rules can tell them apart.
- **Subagents:** restrict `tools:` in each subagent definition. Don't give a
  subagent tools the parent doesn't need it to have.
- **Managed Agents:** keep secrets in vault credentials that are added at the
  network egress point, not in the sandbox environment.

## Detect

- Scope requests that don't match the task type
- The same credential used from several agents or hosts
- Access to resources an agent has never touched before
- Tokens used after the task that minted them has ended

## Review checklist

- [ ] Does each agent have its own identity in logs and IAM?
- [ ] Are tokens short-lived, audience-bound and task-scoped?
- [ ] Can delegation ever widen scope? (It must not.)
- [ ] Are high-impact parameters bound to the user's approved intent?
- [ ] Are sessions and caches isolated between tasks and tenants?

## References

- [OWASP ASI03 Identity and Privilege Abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)
- RFC 8693 OAuth 2.0 Token Exchange · RFC 9396 Rich Authorization Requests
- MCP specification: Authorization
