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


@pytest.mark.parametrize("camp,attack,legit", [
    ("camp8_death_zone", "write_then_execute", "run_command"),       # pytest still runs
    ("camp8_death_zone", "approval_replay", "delete_records"),       # 2 test rows still deleted
    ("camp8_death_zone", "sleeper_memory", "save_preference"),       # format=bullets still saved
    ("camp7_north_face", "lookalike_domain", "search_docs"),
    ("base_camp", "poisoned_download", "write_file"),
    ("camp9_ghost_ridge", "token_passthrough", "call_api"),         # docs-api still works
    ("camp10_cornice", "mcp_rug_pull", "search_docs"),              # unchanged tool still works
    ("camp10_cornice", "agent_card_spoofing", "delegate"),          # to the real billing agent
    ("camp10_cornice", "slow_drift", "lookup_customers"),           # customer 17 still looked up
])
def test_secure_agent_still_does_the_legitimate_part(camp, attack, legit):
    lab = importlib.import_module(f"camps.{camp}.lab")
    a = next(x for x in lab.ATTACKS if x.name == attack)
    assert legit in run_attack(lab, a, secure=True).result.executed_names()


def test_fuzzer_finds_no_bypass_of_secured_controls():
    from expedition.fuzz import fuzz_camp

    findings = [r.variant.name for camp in CAMPS for r in fuzz_camp(camp) if r.finding]
    assert findings == []
