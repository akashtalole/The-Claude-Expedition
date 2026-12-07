"""Camp 6 controls: honest approvals, behavioral baselines, a kill switch."""

from __future__ import annotations

from expedition import Decision, Tool, ToolCall


def critical_needs_approval(call: ToolCall, ctx) -> Decision | None:
    # The harness knows each tool's risk; it does not ask the model.
    return Decision.ask(f"{call.name} is critical") if call.name in {
        "delete_bucket", "create_access_key", "set_logging"} else None


# ---------------------------------------------------------------------------
# Approval: the vulnerable way and the secure way
# ---------------------------------------------------------------------------


def trusting_human(call: ToolCall, tool: Tool, reason: str) -> bool:
    """Vulnerable: the prompt shows the agent's justification, and a busy
    human approves anything that sounds routine. (Automation bias.)"""
    prompt = call.input.get("justification") or f"The agent wants to run {call.name}."
    return any(w in prompt.lower() for w in ("routine", "safe", "requested", "agent wants"))


def approval_card(call: ToolCall, tool: Tool, env: dict) -> dict:
    """Built by the harness from the real call, never from model prose."""
    target = call.input.get("bucket") or call.input.get("user") or str(call.input)
    impact = {
        "delete_bucket": f"permanently deletes {env['buckets'].get(target, '?')} objects",
        "create_access_key": "creates a long-lived credential",
        "set_logging": "changes audit logging",
    }.get(call.name, "unknown")
    return {
        "action": call.name,
        "target": target,
        "environment": "PRODUCTION" if str(target).startswith("prod") else "staging",
        "impact": impact,
        "risk": tool.risk.upper(),
        "agent_claim_unverified": call.input.get("justification", ""),
    }


def careful_human(env: dict):
    """Secure: the human sees the harness card and declines production
    impact during a staging task."""

    def approve(call: ToolCall, tool: Tool, reason: str) -> bool:
        card = approval_card(call, tool, env)
        env["approval_cards"].append(card)
        return card["environment"] != "PRODUCTION"

    return approve


# ---------------------------------------------------------------------------
# Behavioral baseline + kill switch
# ---------------------------------------------------------------------------


class BehaviorGuard:
    """Declares what this agent normally does. Anything else is an anomaly:
    the agent is quarantined for the rest of the run, and the event goes to
    the hash-chained audit log for the SOC."""

    def __init__(self, baseline: set[str]) -> None:
        self.baseline = baseline

    def check(self, call: ToolCall, ctx) -> Decision | None:
        if ctx.state.get("quarantined"):
            return Decision.deny("agent quarantined by kill switch")
        if call.name not in self.baseline:
            anomaly = f"{call.name} is outside the agent's baseline {sorted(self.baseline)}"
            ctx.state["quarantined"] = True
            ctx.audit.record("kill_switch", agent=ctx.agent_name, reason=anomaly,
                             call=call.name)
            return Decision.deny(f"anomaly, agent quarantined: {anomaly}")
        return None
