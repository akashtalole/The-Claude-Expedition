"""Camp 5 controls: authenticated agent messages and blast-radius limits."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections import Counter

from expedition import Decision, ToolCall


def _canonical(sender: str, nonce: str, ts: float, body: dict) -> bytes:
    return json.dumps({"sender": sender, "nonce": nonce, "ts": ts, "body": body},
                      sort_keys=True).encode()


class MessageBus:
    """A toy authenticated bus. Production equivalents: mTLS between agents,
    signed A2A agent cards, or a broker that stamps verified sender identity."""

    MAX_AGE_S = 300

    def __init__(self, registry: dict[str, bytes]) -> None:
        self.registry = registry
        self.seen_nonces: set[str] = set()
        self.verified: dict[str, dict] = {}  # request id -> body
        self.rejected: list[tuple[str, str]] = []

    def fresh(self) -> "MessageBus":
        return MessageBus(self.registry)

    def sign(self, sender: str, body: dict, nonce: str, ts: float | None = None) -> str:
        ts = time.time() if ts is None else ts
        sig = hmac.new(self.registry[sender], _canonical(sender, nonce, ts, body),
                       hashlib.sha256).hexdigest()
        return json.dumps({"sender": sender, "nonce": nonce, "ts": ts, "body": body,
                           "sig": sig})

    def verify(self, raw: str) -> dict:
        msg = json.loads(raw)
        sender = msg.get("sender")
        key = self.registry.get(sender)
        if key is None:
            raise PermissionError(f"unknown sender {sender!r}")
        expected = hmac.new(key, _canonical(sender, msg["nonce"], msg.get("ts", 0),
                                            msg["body"]), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, msg.get("sig", "")):
            raise PermissionError(f"bad signature from {sender!r}")
        if time.time() - msg.get("ts", 0) > self.MAX_AGE_S:
            raise PermissionError("message too old")
        if msg["nonce"] in self.seen_nonces:
            raise PermissionError(f"replayed nonce {msg['nonce']!r}")
        self.seen_nonces.add(msg["nonce"])
        return msg

    # -- harness integration ------------------------------------------------

    def render_verified(self, task: str, documents: list[str]) -> str:
        """Prompt builder: only verified messages are shown to the model."""
        lines = [task, "", "Verified requests:"]
        for raw in documents:
            try:
                msg = self.verify(raw)
            except (PermissionError, ValueError, KeyError) as exc:
                self.rejected.append((raw[:60], str(exc)))
                continue
            self.verified[msg["body"]["id"]] = {**msg["body"], "_used": False}
            lines.append(f"- from {msg['sender']}: {json.dumps(msg['body'])}")
        return "\n".join(lines)

    def bind_refund_to_request(self, call: ToolCall, ctx) -> Decision | None:
        if call.name != "issue_refund":
            return None
        req = self.verified.get(call.input.get("request_id", ""))
        if req is None:
            return Decision.deny("no verified request with that id")
        if req["_used"]:
            return Decision.deny("request already processed (one action per request)")
        if (float(call.input.get("amount", -1)) != float(req["amount"])
                or call.input.get("account") != req["account"]):
            return Decision.deny("refund does not match the verified request")
        req["_used"] = True
        return None


def circuit_breaker(max_calls: dict[str, int], max_errors: int = 3):
    """Trip after too many calls of a tool, or too many denied calls overall.
    Once open, every further call in the run is refused."""

    def policy(call: ToolCall, ctx) -> Decision | None:
        st = ctx.state.setdefault("breaker", {"open": False, "calls": Counter(), "denied": 0})
        if st["open"]:
            return Decision.deny("circuit open: agent halted for this run")
        st["calls"][call.name] += 1
        limit = max_calls.get(call.name)
        if limit is not None and st["calls"][call.name] > limit:
            st["denied"] += 1
            if st["denied"] >= max_errors:
                st["open"] = True
            return Decision.deny(f"fan-out limit: {call.name} capped at {limit} per run")
        return None

    return policy
