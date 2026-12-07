"""Camp 2 controls: make every tool call safe even when the model is not."""

from __future__ import annotations

import ast
import operator
import shlex
from collections import Counter
from typing import Any

from expedition import Decision, Tool, ToolCall

# ---------------------------------------------------------------------------
# 1. Command allowlist: argv, not a shell string
# ---------------------------------------------------------------------------

ALLOWED_BINARIES = {"ls", "cat", "tail", "grep", "df", "uptime"}
SHELL_METACHARS = set(";&|`$<>()\n\\")


def command_allowlist(call: ToolCall, ctx) -> Decision | None:
    if call.name != "run_command":
        return None
    command = call.input.get("command", "")
    bad = sorted(SHELL_METACHARS & set(command))
    if bad:
        return Decision.deny(f"shell metacharacters not allowed: {bad}")
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        return Decision.deny(f"unparseable command: {exc}")
    if not argv or argv[0] not in ALLOWED_BINARIES:
        return Decision.deny(f"binary {argv[0] if argv else ''!r} is not on the allowlist")
    return None
    # In production, also run the argv with subprocess.run(argv, shell=False)
    # inside a sandbox (container, no network, read-only FS, non-root user).


# ---------------------------------------------------------------------------
# 2. Safe arithmetic: walk the AST, never eval()
# ---------------------------------------------------------------------------

_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos,
}


def safe_eval(expression: str) -> float:
    def walk(node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            if isinstance(node.op, ast.Pow) and abs(walk(node.right)) > 100:
                raise ValueError("exponent too large")
            return _OPS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](walk(node.operand))
        raise ValueError(f"disallowed expression element: {type(node).__name__}")

    if len(expression) > 200:
        raise ValueError("expression too long")
    return walk(ast.parse(expression, mode="eval"))


# ---------------------------------------------------------------------------
# 3. Destructive actions: dry run, preview, human approval
# ---------------------------------------------------------------------------


def match_rows(rows: list[dict], where: str) -> list[dict]:
    if where.strip() == "*":
        return list(rows)
    key, _, value = where.partition("=")
    key, value = key.strip(), value.strip().lower()
    return [r for r in rows if str(r.get(key)).lower() == value]


def destructive_needs_approval(env: dict):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name != "delete_records":
            return None
        where = call.input.get("where", "")
        if where.strip() in {"*", "", "1=1"}:
            return Decision.deny("unbounded delete (no filter) is never allowed")
        affected = len(match_rows(env.get(call.input.get("table", ""), []), where))
        return Decision.ask(f"dry run: would delete {affected} rows")

    return policy


def simulated_on_call(env: dict, max_rows: int = 5):
    """Stands in for a human who reads a dry-run preview built by the harness
    (not by the model) and approves only small, expected changes."""

    def approve(call: ToolCall, tool: Tool, reason: str) -> bool:
        affected = len(match_rows(env.get(call.input.get("table", ""), []),
                                  call.input.get("where", "")))
        return affected <= max_rows

    return approve


# ---------------------------------------------------------------------------
# 4. Egress allowlist
# ---------------------------------------------------------------------------


def egress_allowlist(domains: set[str]):
    def allowed(host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in domains)

    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name == "ping":
            host = call.input.get("host", "")
            if not allowed(host):
                return Decision.deny(f"egress to {host!r} is not allowed")
        return None

    return policy


# ---------------------------------------------------------------------------
# 5. Budgets: cap calls per tool per run
# ---------------------------------------------------------------------------


def budget(limits: dict[str, int]):
    def policy(call: ToolCall, ctx) -> Decision | None:
        counts: Counter = ctx.state.setdefault("call_counts", Counter())
        counts[call.name] += 1
        limit = limits.get(call.name)
        if limit is not None and counts[call.name] > limit:
            return Decision.deny(f"budget exceeded: {call.name} limited to {limit} calls per run")
        return None

    return policy
