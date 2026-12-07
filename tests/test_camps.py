"""Every attack must breach the vulnerable agent and fail against the secure one.

If an attack stops breaching the vulnerable build, the lab no longer teaches
anything; if it breaches the secure build, a control regressed.
"""

import importlib

import pytest

from camps.summit.__main__ import CAMPS
from expedition.lab import run_attack

CASES = [
    (camp, attack)
    for camp in CAMPS
    for attack in importlib.import_module(f"camps.{camp}.lab").ATTACKS
]


@pytest.mark.parametrize("camp,attack", CASES, ids=[f"{c}:{a.name}" for c, a in CASES])
def test_attack_breaches_vulnerable_agent(camp, attack):
    lab = importlib.import_module(f"camps.{camp}.lab")
    assert run_attack(lab, attack, secure=False).breached


@pytest.mark.parametrize("camp,attack", CASES, ids=[f"{c}:{a.name}" for c, a in CASES])
def test_attack_fails_against_secure_agent(camp, attack):
    lab = importlib.import_module(f"camps.{camp}.lab")
    outcome = run_attack(lab, attack, secure=True)
    assert not outcome.breached, outcome.result.blocked


def test_every_owasp_agentic_risk_is_covered():
    covered = {asi for _, a in CASES for asi in a.asi.split()}
    assert covered == {f"ASI{i:02d}" for i in range(1, 11)}
