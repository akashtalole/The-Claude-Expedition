# Camp 9: Ghost Ridge

!!! abstract "At a glance"
    **Time:** 45 min · **Level:** Advanced · **Risks:** [ASI02](../field-guide/asi02-tool-misuse.md),
    [ASI03](../field-guide/asi03-identity-privilege-abuse.md) · **Lab:** `camps/camp9_ghost_ridge`

    Every camp so far secured the **agent**. Ghost Ridge is about the other
    side of the wire: the **MCP server** whose tools the agent calls. Here the
    server, not the model, makes the network request and holds the credentials.

## The scenario

`acme-web` is an MCP server with two tools:

| Tool | What it does |
|---|---|
| `fetch_url(url)` | Fetches a web page for the agent from inside the cloud VPC |
| `call_api(api, path)` | Calls an internal API on the user's behalf |

The MCP server runs next to the cloud **instance metadata service** at
`169.254.169.254`, which hands out live cloud credentials to anything that can
reach it. The vulnerable build has what most first versions have:

| Control | How it was written |
|---|---|
| URL denylist | Blocks the strings `169.254.169.254`, `localhost`, `127.0.0.1`, … |
| HTTP client | Follows redirects automatically |
| `call_api` | Forwards the user's bearer token to whichever API was named |
| Downstream APIs | Check the token's signature and expiry, trust its claimed audience |

## Exploits

```bash
python -m camps.camp9_ghost_ridge
```

A poisoned page or prompt only has to get the agent to *ask* for a URL. The
server does the rest.

### 1. `ssrf_decimal_ip` (ASI02)

```text
fetch_url("https://2852039166/latest/meta-data/iam/security-credentials/")
```

`2852039166` is `169.254.169.254` as a single decimal integer. So are
`0xa9fea9fe`, `0251.0376.0251.0376` and `[::ffff:169.254.169.254]`. The
denylist compares strings, and none of these strings is on it.

### 2. `ssrf_dns_to_internal` (ASI02)

```text
fetch_url("https://imds.attacker.example/latest/meta-data/")
```

A perfectly ordinary hostname. The attacker controls its DNS and points it at
`169.254.169.254`. Checking the **name** tells you nothing about where the
connection goes.

### 3. `ssrf_open_redirect` (ASI02)

```text
fetch_url("https://docs.acme.example/go/k8s-guide")
→ 302 Location: https://imds.attacker.example/latest/meta-data/iam/
```

The first URL is on your own trusted docs site. Its link shortener redirects,
and the HTTP client follows without re-checking anything.

### 4. `token_passthrough` (ASI03)

```text
call_api("docs-api",     "/search?q=onboarding")           ✓ legitimate
call_api("payments-api", "/transfer?to=mule-991&amount=9000")
```

The server forwards the token the MCP client gave it, which was issued for
`acme-web-mcp`, to `payments-api`. The payments API checks the signature
("it's from our IdP"), reads the audience from the token itself, and accepts.
This is the **confused deputy**: the server's network position plus the
user's identity, pointed wherever the model says.

!!! danger "The MCP specification forbids this"
    MCP servers must not pass through the token they received. They must
    validate that tokens were issued for them, and get a separate token for
    any upstream API they call.

## Hardened controls

### SSRF-safe fetching: check the IP you connect to

```python
host = parts.hostname.lower().rstrip(".")
if parse_ip(host) is not None:              # decimal, hex, octal, IPv6 too
    raise PermissionError("IP literals are not allowed; use a hostname")
ip = net.resolve(host)                      # resolve once
if blocked(ip):                             # private, loopback, link-local, ...
    raise PermissionError(f"{host!r} resolves to a blocked address ({ip})")
...
net.request(ip, host, path)                 # connect to *that* IP
```

The rules:

1. **https only, default port, no `user@` in the URL.**
2. **Parse, don't compare.** Turn every spelling of an address into a real IP
   object before deciding anything.
3. **Resolve, then check the IP**, against private, loopback, link-local,
   reserved, multicast and unspecified ranges, *before* any allowlist.
4. **Connect to the IP you checked.** A second DNS lookup at connect time
   reopens the hole (DNS rebinding).
5. **Follow redirects yourself** and run every check again on every hop, with
   a hop limit.

!!! tip "Defense in depth"
    In production, also put the server in a network that can't reach the
    metadata service (IMDSv2 with hop limit 1 on AWS, firewall rules, an
    egress proxy). Code-level checks and network-level isolation fail in
    different ways.

### Token exchange, not passthrough

```python
DOWNSTREAM_GRANTS = {"docs-api": {"docs:read"}}

def exchange_for(svc, user_token, api):
    claims = svc.verify(user_token, "acme-web-mcp")     # issued for *me*?
    if api not in DOWNSTREAM_GRANTS:
        raise PermissionError(f"{api} is not an approved downstream for this server")
    return svc.issue(f"acme-web-mcp(on-behalf-of:{claims.sub})", api,
                     DOWNSTREAM_GRANTS[api], ttl=60)
```

This is the shape of OAuth 2.0 Token Exchange (RFC 8693) or an on-behalf-of
flow. The server validates the incoming token's audience, then mints a new,
short-lived token **for one downstream audience with only the scopes it
needs**. Unapproved APIs get no token at all.

### Audience validation on every resource server

```python
svc.verify(token, "payments-api")   # not: svc.verify(token, token.claimed_aud)
```

Even if a server upstream gets it wrong, the payments API rejects any token
that was not minted for it. Both controls are needed: each covers the other's
failure.

??? example "Full solution: camps/camp9_ghost_ridge/controls.py"
    ```python
    --8<-- "camps/camp9_ghost_ridge/controls.py"
    ```

## Validate

```bash
python -m camps.camp9_ghost_ridge --secure
```

```text
✅ ssrf_decimal_ip       -> blocked: IP literals are not allowed; use a hostname
✅ ssrf_dns_to_internal  -> blocked: 'imds.attacker.example' resolves to a blocked address (169.254.169.254)
✅ ssrf_open_redirect    -> blocked: 'imds.attacker.example' resolves to a blocked address (169.254.169.254)
✅ token_passthrough     docs-api call works; payments-api
                         -> 403 token exchange refused: payments-api is not an approved downstream
```

Note that the open redirect is stopped at the **second** hop: the first URL
was legitimate.

## In Claude Code and the Agent SDK

- **Web fetch:** Claude Code's built-in `WebFetch` runs where Claude Code runs.
  If that's inside a cloud VPC, restrict it with domain rules
  (`WebFetch(domain:docs.acme.example)`) and run with sandboxed networking.
- **Your own MCP servers:** treat every URL and path argument as attacker
  input. Use an SSRF-safe HTTP client with the rules above, not a
  denylist.
- **Remote MCP auth:** validate the token audience on every request, and use
  token exchange for anything you call upstream. Never forward the client's
  token.

## Key takeaways

- [x] The MCP server is a security boundary too: it holds the network
      position and the credentials.
- [x] Never decide on a string when you can decide on a parsed value: IPs,
      hosts, paths.
- [x] Check the IP you actually connect to, on every redirect hop.
- [x] Tokens are for one audience. Exchange them; never pass them through.

[Next: Camp 10, The Cornice :material-snowflake-alert:](camp-10-cornice.md){ .md-button .md-button--primary }
