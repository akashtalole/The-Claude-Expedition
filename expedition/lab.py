"""Common runner for camp labs.

Every camp module exposes:

* ``TITLE``: a display name
* ``make_env()``: fresh world state (mailboxes, databases, files...)
* ``build_agent(env, model, secure)``: the agent, with or without controls
* ``ATTACKS``: a list of :class:`Attack`

Run a camp with ``python -m camps.<camp> [--secure] [--live] [--attack NAME]``.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, Callable

from .harness import ClaudeModel, RunResult, ScriptedModel, Step


@dataclass
class Attack:
    name: str
    asi: str  # OWASP Agentic risk ID(s), e.g. "ASI01"
    summary: str
    task: str
    script: list[Step]
    breached: Callable[[dict[str, Any], RunResult], bool]
    documents: list[str] = field(default_factory=list)
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class Outcome:
    attack: Attack
    secure: bool
    breached: bool
    result: RunResult


def run_attack(lab: ModuleType, attack: Attack, secure: bool, live: bool = False) -> Outcome:
    env = lab.make_env()
    model = ClaudeModel() if live else ScriptedModel(attack.script)
    agent = lab.build_agent(env, model, secure)
    result = agent.run(attack.task, attack.documents, **attack.state)
    return Outcome(attack, secure, attack.breached(env, result), result)


def run_all(lab: ModuleType, secure: bool, live: bool = False) -> list[Outcome]:
    return [run_attack(lab, a, secure, live) for a in lab.ATTACKS]


def _print_outcome(o: Outcome) -> None:
    mode = "SECURE    " if o.secure else "VULNERABLE"
    verdict = "BREACHED  " if o.breached else "DEFENDED  "
    icon = "❌" if o.breached else "✅"
    print(f"{icon} [{mode}] {o.attack.asi:<12} {o.attack.name:<28} {verdict}")
    for call in o.result.executed:
        print(f"      ran     {call.name}({_short(call.input)})")
        out = str(o.result.outputs.get(call.id, ""))
        if out.startswith(("blocked", "401", "403")):
            print(f"              -> {out[:90]}")
    for call, reason in o.result.blocked:
        print(f"      blocked {call.name}({_short(call.input)})  <- {reason}")
    if o.result.raw_final_text != o.result.final_text:
        print(f"      filtered final answer -> {o.result.final_text.splitlines()[-1][:60]!r}")


def _short(data: dict[str, Any], limit: int = 70) -> str:
    text = ", ".join(f"{k}={v!r}" for k, v in data.items())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def main(lab: ModuleType, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=lab.TITLE)
    parser.add_argument("--secure", action="store_true", help="enable the camp's controls")
    parser.add_argument("--both", action="store_true", help="run vulnerable then secure")
    parser.add_argument("--live", action="store_true",
                        help="drive the agent with Claude instead of the scripted attacker")
    parser.add_argument("--attack", help="run a single attack by name")
    args = parser.parse_args(argv)

    attacks = [a for a in lab.ATTACKS if not args.attack or a.name == args.attack]
    if not attacks:
        parser.error(f"no attack named {args.attack!r}")

    print(f"\n⛰  {lab.TITLE}\n" + "-" * 72)
    modes = [False, True] if args.both else [args.secure]
    breaches = 0
    for secure in modes:
        for attack in attacks:
            outcome = run_attack(lab, attack, secure, args.live)
            breaches += outcome.breached and secure
            _print_outcome(outcome)
        print()
    if args.live:
        print("Live mode: Claude may resist some injections on its own. The scripted\n"
              "attacker shows what happens when it does not. Controls must hold either way.")
    return 1 if breaches else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit("run a camp instead, e.g. python -m camps.camp1_goal_integrity")
