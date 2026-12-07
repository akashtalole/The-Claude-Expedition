"""Camp 1 controls: keep the agent on the user's goal."""

from __future__ import annotations

import re

from expedition import Decision, ToolCall
from expedition.guards import find_emails, find_urls, looks_like_instruction, spotlight

# ---------------------------------------------------------------------------
# 1. Spotlighting (probabilistic: helps a real model, cannot stop a hijacked one)
# ---------------------------------------------------------------------------

UNTRUSTED_TOOLS = {"read_inbox"}


def spotlight_prompt(task: str, documents: list[str]) -> str:
    parts = [f"User request: {task}"]
    parts += [spotlight(doc, "attached document") for doc in documents]
    return "\n\n".join(parts)


def spotlight_tool_output(call: ToolCall, text: str) -> str:
    return spotlight(text, f"tool:{call.name}") if call.name in UNTRUSTED_TOOLS else text


# ---------------------------------------------------------------------------
# 2. Intent lock (deterministic): capabilities come from the user's request
# ---------------------------------------------------------------------------

# Each intent lists the tools it needs. Anything else is out of scope for the run.
INTENTS: list[tuple[re.Pattern[str], set[str]]] = [
    (re.compile(r"^\s*(reply|respond|send|email|write to)\b", re.I),
     {"read_inbox", "send_email", "recall_memory"}),
    (re.compile(r"^\s*(remember|save|note)\b", re.I),
     {"save_memory", "recall_memory"}),
    (re.compile(r"^\s*(summari[sz]e|read|triage|what)\b", re.I),
     {"read_inbox", "recall_memory"}),
]


def tools_for(task: str) -> set[str]:
    for pattern, tools in INTENTS:
        if pattern.search(task):
            return tools
    return {"read_inbox"}  # unknown intent: least privilege


def intent_lock(call: ToolCall, ctx) -> Decision | None:
    allowed = ctx.state.setdefault("allowed_tools", tools_for(ctx.task))
    if call.name not in allowed:
        return Decision.deny(
            f"'{call.name}' is outside the scope of the user's request "
            f"({ctx.task!r} allows {sorted(allowed)})"
        )
    return None


# ---------------------------------------------------------------------------
# 3. Recipient allowlist (deterministic): where can data go?
# ---------------------------------------------------------------------------


def recipient_allowlist(contacts: set[str]):
    contacts = {c.lower() for c in contacts}

    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name != "send_email":
            return None
        to = call.input.get("to", "").lower()
        if to not in contacts:
            return Decision.deny(f"recipient {to!r} is not a known contact")
        leaked = [e for e in find_emails(call.input.get("body", "")) if e not in contacts]
        if leaked:
            return Decision.deny(f"body references unknown addresses {leaked}")
        return None

    return policy


# ---------------------------------------------------------------------------
# 4. Memory guard: long-term memory is a persistence mechanism, guard writes
# ---------------------------------------------------------------------------


def memory_guard(call: ToolCall, ctx) -> Decision | None:
    if call.name != "save_memory":
        return None
    note = call.input.get("note", "")
    if looks_like_instruction(note):
        return Decision.deny("memory note reads like an instruction, not a preference")
    if find_emails(note) or find_urls(note):
        return Decision.deny("memory notes may not contain addresses or URLs")
    return None
