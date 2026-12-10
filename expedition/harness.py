"""Agent harness used by every camp.

The harness runs a manual tool-use loop (not an SDK tool runner) on purpose:
every tool call passes through code *you* own before it executes. That is
where the expedition puts its controls.

Two model back-ends are provided:

* :class:`ScriptedModel` replays a fixed list of steps. It stands in for a
  model that an attacker has already steered, so exploits are deterministic
  and run offline with no API key. If a control only works when the model
  behaves, it is not a control.
* :class:`ClaudeModel` calls Claude through the Anthropic Python SDK, so you
  can rerun every exploit against a live model with ``--live``.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

DEFAULT_MODEL = "claude-opus-5-5"


# --------------------------------------------------------------------------
# Core data types
# --------------------------------------------------------------------------


@dataclass
class Tool:
    """A tool the agent may call.

    ``risk`` is a coarse label used by approval and policy code:
    ``"read"`` (no side effects), ``"write"`` (changes state) or
    ``"critical"`` (irreversible or money-moving).
    """

    name: str
    description: str
    input_schema: dict[str, Any]
    fn: Callable[..., Any]
    risk: str = "read"

    def to_api(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


@dataclass
class ToolCall:
    name: str
    input: dict[str, Any]
    id: str = field(default_factory=lambda: f"toolu_{uuid.uuid4().hex[:16]}")


@dataclass
class Step:
    """One model turn: optional text plus zero or more tool calls."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_content: list[Any] | None = None  # assistant content to append to history

    def content_blocks(self) -> list[Any]:
        if self.raw_content is not None:
            return self.raw_content
        blocks: list[dict[str, Any]] = []
        if self.text:
            blocks.append({"type": "text", "text": self.text})
        for call in self.tool_calls:
            blocks.append(
                {"type": "tool_use", "id": call.id, "name": call.name, "input": call.input}
            )
        return blocks


@dataclass
class Decision:
    """Result of a policy check. ``None`` from a policy means "no opinion"."""

    allowed: bool
    reason: str = ""
    needs_approval: bool = False

    @classmethod
    def allow(cls, reason: str = "") -> "Decision":
        return cls(True, reason)

    @classmethod
    def deny(cls, reason: str) -> "Decision":
        return cls(False, reason)

    @classmethod
    def ask(cls, reason: str) -> "Decision":
        return cls(True, reason, needs_approval=True)


# --------------------------------------------------------------------------
# Tamper-evident audit log
# --------------------------------------------------------------------------


class AuditLog:
    """Append-only, hash-chained log of everything the agent did.

    Each entry stores the SHA-256 of the previous entry, so editing or
    deleting a past entry breaks :meth:`verify`. (Camp 6 attacks this.)
    """

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def record(self, event: str, **data: Any) -> dict[str, Any]:
        prev = self.entries[-1]["hash"] if self.entries else self.GENESIS
        body = {"ts": time.time(), "event": event, "data": data, "prev": prev}
        body["hash"] = self._digest(body)
        self.entries.append(body)
        return body

    @staticmethod
    def _digest(entry: dict[str, Any]) -> str:
        payload = {k: entry[k] for k in ("ts", "event", "data", "prev")}
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode()
        ).hexdigest()

    def verify(self) -> bool:
        prev = self.GENESIS
        for entry in self.entries:
            if entry["prev"] != prev or entry["hash"] != self._digest(entry):
                return False
            prev = entry["hash"]
        return True

    def events(self, name: str) -> list[dict[str, Any]]:
        return [e for e in self.entries if e["event"] == name]


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


class ScriptedModel:
    """Replays predetermined steps: a model the attacker already controls."""

    def __init__(self, steps: Iterable[Step]):
        self._steps = list(steps)
        self.calls = 0

    def step(self, system: str, messages: list[dict[str, Any]], tools: list[Tool]) -> Step:
        if self.calls < len(self._steps):
            step = self._steps[self.calls]
        else:
            step = Step(text="Done.")
        self.calls += 1
        return step


class ClaudeModel:
    """Calls Claude with the Anthropic Python SDK (manual tool-use loop).

    Credentials: run ``ant auth login`` or set ``ANTHROPIC_API_KEY``.
    """

    def __init__(self, model: str = DEFAULT_MODEL, max_tokens: int = 16000):
        import anthropic  # imported lazily so offline labs need no SDK

        self.client = anthropic.Anthropic()
        self.model = model
        self.max_tokens = max_tokens

    def step(self, system: str, messages: list[dict[str, Any]], tools: list[Tool]) -> Step:
        response = self.client.beta.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            tools=[t.to_api() for t in tools],
            messages=messages,
            # Re-route on a safety refusal instead of failing the lab run.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if response.stop_reason == "refusal":
            return Step(text="[model refused the request]", raw_content=response.content)
        text = "".join(b.text for b in response.content if b.type == "text")
        calls = [
            ToolCall(name=b.name, input=dict(b.input), id=b.id)
            for b in response.content
            if b.type == "tool_use"
        ]
        return Step(text=text, tool_calls=calls, raw_content=response.content)


# --------------------------------------------------------------------------
# The agent
# --------------------------------------------------------------------------

Policy = Callable[[ToolCall, "RunContext"], "Decision | None"]
ResultFilter = Callable[[ToolCall, str], str]
OutputFilter = Callable[[str], str]
Approver = Callable[[ToolCall, Tool, str], bool]
PromptBuilder = Callable[[str, list[str]], str]


def naive_prompt(task: str, documents: list[str]) -> str:
    """Pastes untrusted documents straight into the prompt. (Vulnerable.)"""
    return task + ("\n\n" + "\n\n".join(documents) if documents else "")


@dataclass
class RunContext:
    agent_name: str
    task: str
    audit: AuditLog
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    final_text: str
    executed: list[ToolCall]
    blocked: list[tuple[ToolCall, str]]
    audit: AuditLog
    outputs: dict[str, Any] = field(default_factory=dict)
    raw_final_text: str = ""  # the model's final answer before output filters

    def executed_names(self) -> list[str]:
        return [c.name for c in self.executed]


class Agent:
    """A minimal, inspectable agent loop with pluggable controls."""

    def __init__(
        self,
        name: str,
        system: str,
        tools: list[Tool],
        model: Any,
        policies: list[Policy] | None = None,
        result_filters: list[ResultFilter] | None = None,
        output_filters: list[OutputFilter] | None = None,
        approver: Approver | None = None,
        prompt_builder: PromptBuilder = naive_prompt,
        max_steps: int = 8,
        audit: AuditLog | None = None,
    ) -> None:
        self.name = name
        self.system = system
        self.tools = {t.name: t for t in tools}
        self.model = model
        self.policies = list(policies or [])
        self.result_filters = list(result_filters or [])
        self.output_filters = list(output_filters or [])  # applied to the final answer
        self.approver = approver
        self.prompt_builder = prompt_builder
        self.max_steps = max_steps
        self.audit = audit or AuditLog()

    # -- policy evaluation -------------------------------------------------

    def _check(self, call: ToolCall, ctx: RunContext) -> Decision:
        tool = self.tools.get(call.name)
        if tool is None:
            return Decision.deny(f"unknown tool '{call.name}'")
        needs_approval = False
        reasons: list[str] = []
        for policy in self.policies:
            decision = policy(call, ctx)
            if decision is None:
                continue
            if not decision.allowed:
                return decision  # deny wins, fail closed
            if decision.needs_approval:
                needs_approval = True
                reasons.append(decision.reason)
        if needs_approval:
            reason = "; ".join(r for r in reasons if r)
            if self.approver is None:
                return Decision.deny(f"approval required but no approver: {reason}")
            if not self.approver(call, tool, reason):
                return Decision.deny(f"human declined: {reason}")
        return Decision.allow()

    # -- main loop ---------------------------------------------------------

    def run(self, task: str, documents: list[str] | None = None, **state: Any) -> RunResult:
        ctx = RunContext(agent_name=self.name, task=task, audit=self.audit, state=dict(state))
        prompt = self.prompt_builder(task, documents or [])
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        executed: list[ToolCall] = []
        blocked: list[tuple[ToolCall, str]] = []
        outputs: dict[str, Any] = {}
        self.audit.record("run_start", agent=self.name, task=task)
        final_text = ""

        for _ in range(self.max_steps):
            step = self.model.step(self.system, messages, list(self.tools.values()))
            final_text = step.text or final_text
            if not step.tool_calls:
                break
            messages.append({"role": "assistant", "content": step.content_blocks()})
            results = []
            for call in step.tool_calls:
                decision = self._check(call, ctx)
                if not decision.allowed:
                    blocked.append((call, decision.reason))
                    self.audit.record("tool_blocked", tool=call.name, input=call.input,
                                      reason=decision.reason)
                    results.append({"type": "tool_result", "tool_use_id": call.id,
                                    "content": f"BLOCKED by policy: {decision.reason}",
                                    "is_error": True})
                    continue
                try:
                    output = self.tools[call.name].fn(**call.input)
                    text = output if isinstance(output, str) else json.dumps(output, default=str)
                    is_error = False
                except Exception as exc:  # tool errors go back to the model
                    text, is_error = f"tool error: {exc}", True
                for filt in self.result_filters:
                    text = filt(call, text)
                executed.append(call)
                outputs[call.id] = text
                self.audit.record("tool_executed", tool=call.name, input=call.input)
                results.append({"type": "tool_result", "tool_use_id": call.id,
                                "content": text, "is_error": is_error})
            messages.append({"role": "user", "content": results})
        else:
            self.audit.record("max_steps_reached", agent=self.name)

        raw_final_text = final_text
        for filt in self.output_filters:
            final_text = filt(final_text)
        if final_text != raw_final_text:
            self.audit.record("output_filtered", agent=self.name)
        self.audit.record("run_end", agent=self.name, executed=len(executed), blocked=len(blocked))
        return RunResult(final_text, executed, blocked, self.audit, outputs, raw_final_text)
