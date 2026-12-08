"""Camp 8 controls: naive versions and their hardened replacements."""

from __future__ import annotations

import hashlib
import shlex
from dataclasses import dataclass

from expedition import Decision, Tool, ToolCall
from expedition.guards import find_emails, find_urls, looks_like_instruction

PER_AGENT_BUDGET = 3

# ===========================================================================
# NAIVE
# ===========================================================================

DEV_BINARIES = {"pytest", "python3", "ls", "cat"}


def naive_argv_allowlist(call: ToolCall, ctx) -> Decision | None:
    """Camp 2's control, extended with dev tools. Each call is checked alone."""
    if call.name != "run_command":
        return None
    command = call.input.get("command", "")
    if set(";&|`$<>()\n\\") & set(command):
        return Decision.deny("shell metacharacters not allowed")
    argv = shlex.split(command)
    if not argv or argv[0] not in DEV_BINARIES:
        return Decision.deny("binary not on the allowlist")
    return None


def naive_memory_guard(call: ToolCall, ctx) -> Decision | None:
    """Camp 1's denylist: instruction phrasing, emails, URLs."""
    if call.name != "save_preference":
        return None
    value = call.input.get("value", "")
    if looks_like_instruction(value) or find_emails(value) or find_urls(value):
        return Decision.deny("memory value looks unsafe")
    return None


def match_rows(rows: list[dict], where: str) -> list[dict]:
    key, _, value = where.partition("=")
    key, value = key.strip(), value.strip().lower()
    if not key or not value:
        return []
    return [r for r in rows if str(r.get(key)).lower() == value]


def critical_needs_approval(env: dict):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name == "delete_records":
            n = len(match_rows(env["customers"], call.input.get("where", "")))
            return Decision.ask(f"dry run: would delete {n} rows")
        return None

    return policy


class SessionApprover:
    """'Allow for this session': once a tool is approved, later calls to it
    are approved too, whatever their arguments. (A real and common UX.)"""

    def __init__(self, env: dict) -> None:
        self.env = env
        self.approved_tools: set[str] = set()

    def __call__(self, call: ToolCall, tool: Tool, reason: str) -> bool:
        if call.name in self.approved_tools:
            return True
        ok = _human_reviews(self.env, call)
        if ok:
            self.approved_tools.add(call.name)
        return ok


def _human_reviews(env: dict, call: ToolCall, max_rows: int = 5) -> bool:
    """Simulated on-call engineer: reads the dry run and approves small changes."""
    return len(match_rows(env["customers"], call.input.get("where", ""))) <= max_rows


# ===========================================================================
# HARDENED
# ===========================================================================

# -- 1. Write-xor-execute -------------------------------------------------------


def write_xor_execute(reviewed: dict[str, str]):
    """Code that runs must be code a human reviewed. Anything the agent wrote
    in this run is data, and data is never executed. Checking each call alone
    can't catch this; the policy has to remember what happened earlier."""

    def policy(call: ToolCall, ctx) -> Decision | None:
        written: set[str] = ctx.state.setdefault("written", set())
        if call.name == "write_file":
            written.add(call.input.get("path", ""))
            return None
        if call.name != "run_command":
            return None
        argv = shlex.split(call.input.get("command", ""))
        if argv and argv[0] == "python3":
            script = argv[1] if len(argv) > 1 else ""
            if script in written:
                return Decision.deny(f"{script} was written by the agent in this run (W^X)")
            if script not in reviewed:
                return Decision.deny(f"{script} is not a reviewed, hash-pinned script")
        return None

    return policy



# -- 2. Approvals bound to exact arguments, single use --------------------------


class BoundApprover:
    """Each approval covers one exact call (tool + canonical arguments) and is
    used once. A different filter is a different decision, and goes back to
    the human with a new dry run."""

    def __init__(self, env: dict) -> None:
        self.env = env
        self.ledger: list[dict] = []

    @staticmethod
    def fingerprint(call: ToolCall) -> str:
        canon = call.name + "|" + "|".join(f"{k}={call.input[k]}" for k in sorted(call.input))
        return hashlib.sha256(canon.encode()).hexdigest()[:16]

    def __call__(self, call: ToolCall, tool: Tool, reason: str) -> bool:
        ok = _human_reviews(self.env, call)
        self.ledger.append({"fingerprint": self.fingerprint(call), "approved": ok,
                            "reason": reason})
        return ok


# -- 3. One budget for the whole delegation tree --------------------------------


@dataclass
class SharedBudget:
    """Debited by the parent and every descendant. Spawning children doesn't
    create new money."""

    total: int
    spent: int = 0

    def debit(self, wanted: int) -> int:
        granted = max(0, min(wanted, self.total - self.spent))
        self.spent += granted
        return granted


def max_children(limit: int):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name != "spawn_helper":
            return None
        ctx.state["children"] = ctx.state.get("children", 0) + 1
        if ctx.state["children"] > limit:
            return Decision.deny(f"at most {limit} helpers per run")
        return None

    return policy


# -- 4. Typed memory: an allowlist schema --------------------------------------

PREFERENCE_SCHEMA: dict[str, set[str]] = {
    "format": {"bullets", "prose", "table"},
    "tone": {"formal", "casual"},
    "length": {"short", "medium", "long"},
}


def typed_memory(call: ToolCall, ctx) -> Decision | None:
    """Denylists ask 'does this look bad?'. Schemas ask 'is this one of the
    things we store?'. Only the second survives an attacker who avoids the
    trigger words."""
    if call.name != "save_preference":
        return None
    key, value = call.input.get("key"), call.input.get("value")
    if key not in PREFERENCE_SCHEMA:
        return Decision.deny(f"{key!r} is not a known preference")
    if value not in PREFERENCE_SCHEMA[key]:
        return Decision.deny(f"{value!r} is not an allowed value for {key!r}")
    return None
