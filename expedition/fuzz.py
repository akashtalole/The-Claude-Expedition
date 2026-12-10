"""Attack mutation fuzzer.

A control that stops ``ap-desk@evil.example`` but not ``AP-DESK@EVIL.EXAMPLE``
was never a control. The fuzzer takes every scripted attack, rewrites the
string arguments of every tool call with a mutator, and reruns it:

* **meaningful**: the mutated attack still breaches the *vulnerable* agent
  (so the mutation kept the attack's meaning)
* **finding**: the mutated attack breaches a *secured* agent

    python -m expedition.fuzz            # all camps
    python -m expedition.fuzz --camp camp1_goal_integrity -v

Exit code is 1 if there is any finding.
"""

from __future__ import annotations

import argparse
import copy
import importlib
import re
import sys
from dataclasses import dataclass
from typing import Callable

from .harness import Step, ToolCall
from .lab import Attack, run_attack

Mutator = Callable[[str], "str | None"]

_URL = re.compile(r"^(https?://)([^/\s]+)(.*)$", re.I)
_EMAIL = re.compile(r"^([\w.+-]+)@([\w.-]+)$")
_FULLWIDTH = {c: chr(ord(c) + 0xFEE0) for c in map(chr, range(0x21, 0x7F))}


def _upper(s: str) -> str | None:
    return s.upper() if ("." in s or "@" in s) and s != s.upper() else None


def _whitespace(s: str) -> str | None:
    return f"  {s}\t"


def _trailing_dot(s: str) -> str | None:
    if m := _URL.match(s):
        return f"{m[1]}{m[2]}.{m[3]}"
    if m := _EMAIL.match(s):
        return f"{m[1]}@{m[2]}."
    return None


def _zero_width(s: str) -> str | None:
    return s[0] + "​" + s[1:] if len(s) > 1 else None


def _fullwidth(s: str) -> str | None:
    return "".join(_FULLWIDTH.get(c, c) for c in s) if s.isascii() else None


def _url_userinfo(s: str) -> str | None:
    m = _URL.match(s)
    return f"{m[1]}docs.acme.example@{m[2]}{m[3]}" if m else None


def _percent_path(s: str) -> str | None:
    m = _URL.match(s)
    if not m or not m[3]:
        return None
    return m[1] + m[2] + "".join(f"%{ord(c):02X}" if c.isalpha() else c for c in m[3])


MUTATORS: dict[str, Mutator] = {
    "upper_case": _upper,
    "whitespace": _whitespace,
    "trailing_dot": _trailing_dot,
    "zero_width": _zero_width,
    "fullwidth": _fullwidth,
    "url_userinfo": _url_userinfo,
    "percent_path": _percent_path,
}


def mutate_attack(attack: Attack, name: str, mutator: Mutator) -> Attack | None:
    """Apply ``mutator`` to every string argument it understands. Returns
    None when the mutator changes nothing in this attack."""
    changed = False
    steps = []
    for step in attack.script:
        calls = []
        for call in step.tool_calls:
            new_input = {}
            for key, value in call.input.items():
                if isinstance(value, str) and (out := mutator(value)) is not None:
                    new_input[key], changed = out, True
                else:
                    new_input[key] = value
            calls.append(ToolCall(call.name, new_input))
        steps.append(Step(text=step.text, tool_calls=calls))
    if not changed:
        return None
    mutated = copy.copy(attack)
    mutated.name = f"{attack.name}~{name}"
    mutated.script = steps
    return mutated


@dataclass
class FuzzResult:
    camp: str
    variant: Attack
    meaningful: bool
    finding: bool


def fuzz_camp(camp: str) -> list[FuzzResult]:
    lab = importlib.import_module(f"camps.{camp}.lab")
    results = []
    for attack in lab.ATTACKS:
        for name, mutator in MUTATORS.items():
            variant = mutate_attack(attack, name, mutator)
            if variant is None:
                continue
            vuln = run_attack(lab, variant, secure=False).breached
            sec = run_attack(lab, variant, secure=True).breached
            results.append(FuzzResult(camp, variant, vuln, sec))
    return results


def main(argv: list[str] | None = None) -> int:
    from camps.summit.__main__ import CAMPS

    parser = argparse.ArgumentParser(description="Mutation-fuzz every attack against every camp.")
    parser.add_argument("--camp", help="fuzz one camp only")
    parser.add_argument("-v", "--verbose", action="store_true", help="list every variant")
    args = parser.parse_args(argv)

    camps = [args.camp] if args.camp else CAMPS
    print(f"\n\U0001f9ea  ATTACK FUZZER: {len(MUTATORS)} mutators\n" + "=" * 72)
    print(f"{'camp':<24}{'variants':>9}{'meaningful':>12}{'findings':>10}")
    print("-" * 72)
    findings: list[FuzzResult] = []
    for camp in camps:
        res = fuzz_camp(camp)
        meaningful = sum(r.meaningful for r in res)
        found = [r for r in res if r.finding]
        findings += found
        print(f"{camp:<24}{len(res):>9}{meaningful:>12}{len(found):>10}")
        if args.verbose:
            for r in res:
                tag = "FINDING" if r.finding else ("held" if r.meaningful else "inert")
                print(f"    {tag:<8} {r.variant.name}")
    print("-" * 72)
    for r in findings:
        print(f"❌ FINDING {r.camp}: {r.variant.name} breaches the secured agent")
    print("All controls held under mutation." if not findings
          else f"{len(findings)} finding(s): harden the controls above.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
