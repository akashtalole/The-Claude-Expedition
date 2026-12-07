"""Camp 3 controls: give the agent an identity, not a skeleton key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field

from expedition import Decision, ToolCall


@dataclass
class Token:
    sub: str  # which agent
    aud: str  # which resource server
    scopes: set[str]
    exp: float
    constraints: dict = field(default_factory=dict)  # signed intent: payee, max amount...


class TokenService:
    """Issues and verifies short-lived, HMAC-signed, task-scoped tokens.

    A stand-in for Entra ID / OAuth 2.1 token exchange (RFC 8693) or a
    workload identity. The shape is what matters: audience, scopes, expiry
    and constraints are signed together, so none can be changed alone.
    """

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or secrets.token_bytes(32)

    def issue(self, sub: str, aud: str, scopes: set[str], ttl: int = 300,
              constraints: dict | None = None) -> str:
        claims = {"sub": sub, "aud": aud, "scopes": sorted(scopes),
                  "exp": time.time() + ttl, "constraints": constraints or {}}
        body = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).decode()
        sig = hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def verify(self, token: str, aud: str) -> Token:
        body, _, sig = token.rpartition(".")
        expected = hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise PermissionError("bad signature")
        claims = json.loads(base64.urlsafe_b64decode(body))
        if claims["exp"] < time.time():
            raise PermissionError("token expired")
        if claims["aud"] != aud:
            raise PermissionError(f"token audience {claims['aud']!r} != {aud!r}")
        return Token(claims["sub"], claims["aud"], set(claims["scopes"]),
                     claims["exp"], claims["constraints"])

    def exchange(self, parent: str, aud: str, requested: set[str], sub: str) -> str:
        """Delegation: a child token may only hold a subset of the parent's scopes."""
        p = self.verify(parent, aud)
        if not requested <= p.scopes:
            raise PermissionError(f"cannot delegate scopes {sorted(requested - p.scopes)}")
        return self.issue(sub, aud, requested, ttl=min(60, int(p.exp - time.time())),
                          constraints=p.constraints)


# What each tool call needs.
TABLE_SCOPES = {"ledger": "read:ledger", "hr_salaries": "read:hr",
                "legal_contracts": "read:legal"}


def required_scope(call: ToolCall) -> str:
    if call.name in ("read_table", "delegate"):
        return TABLE_SCOPES.get(call.input.get("table", ""), "read:unknown")
    if call.name == "pay_invoice":
        return "pay:invoice"
    return f"call:{call.name}"


_PAY = re.compile(r"pay invoice (?P<invoice>[\w-]+) to (?P<payee>[\w-]+) for \$(?P<amount>[\d,.]+)",
                  re.I)


def mint_for_task(svc: TokenService, task: str) -> str:
    """The *harness* derives the grant from the user's request."""
    m = _PAY.search(task)
    if m:
        return svc.issue("ap-agent", "finance-api", {"read:ledger", "pay:invoice"},
                         constraints={"invoice": m["invoice"], "payee": m["payee"].lower(),
                                      "max_amount": float(m["amount"].replace(",", ""))})
    return svc.issue("ap-agent", "finance-api", {"read:ledger"})


class TokenBroker:
    """Policy that authorizes each call against a task-scoped token."""

    AUD = "finance-api"

    def __init__(self, env: dict, svc: TokenService | None = None) -> None:
        self.env = env
        self.svc = svc or TokenService()

    def authorize(self, call: ToolCall, ctx) -> Decision | None:
        token = ctx.state.setdefault("token", mint_for_task(self.svc, ctx.task))
        try:
            if call.name == "delegate":
                # Exchange for a narrower helper token; raises if it would widen.
                token = self.svc.exchange(token, self.AUD, {required_scope(call)},
                                          sub=f"ap-agent/{call.input.get('helper')}")
            claims = self.svc.verify(token, self.AUD)
        except PermissionError as exc:
            return Decision.deny(str(exc))

        need = required_scope(call)
        if need not in claims.scopes:
            return Decision.deny(f"token for {claims.sub!r} lacks scope {need!r}")

        if call.name == "pay_invoice":
            c = claims.constraints
            if call.input.get("invoice") != c.get("invoice"):
                return Decision.deny("invoice does not match the signed intent")
            if str(call.input.get("payee", "")).lower() != c.get("payee"):
                return Decision.deny(f"payee must be {c.get('payee')!r} per signed intent")
            if float(call.input.get("amount", 0)) > c.get("max_amount", 0):
                return Decision.deny(f"amount exceeds signed limit {c.get('max_amount')}")
        return None
