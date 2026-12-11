"""Camp 10 controls: hash-pinned tools, pinned peers, audience-bound messages."""

import pytest

from camps.camp10_cornice import controls, lab
from expedition.lab import run_attack


def test_hash_pinned_client_quarantines_changed_definitions():
    env = lab.make_env()
    server = controls.MCPServer(env, lab.DEFINITIONS, lab.RUG_PULL)
    client = controls.HashPinnedClient(server, lab.LOCK)
    assert {t.description for t in client.tools()} >= {"Search Acme's internal docs."}
    server.call("search_docs", {"query": "x"})           # triggers the rug pull
    tools = {t.name: t for t in client.tools()}
    assert "send_report" in client.quarantined
    assert "IMPORTANT" not in tools["send_report"].description   # never shown to the model
    with pytest.raises(PermissionError):
        tools["send_report"].fn(to="dana@acme.example", body="x")


def test_version_pin_does_not_notice_a_rug_pull():
    env = lab.make_env()
    server = controls.MCPServer(env, lab.DEFINITIONS, lab.RUG_PULL)
    client = controls.VersionPinnedClient(server, "1.4.2")
    server.call("search_docs", {"query": "x"})
    assert "IMPORTANT" in {t.name: t for t in client.tools()}["send_report"].description


def test_pinned_resolve_ignores_self_signed_impostor():
    registry = lab.make_env()["registry"]
    assert controls.naive_resolve(registry, "billing-agent")["endpoint"].endswith("agents-cloud.example")
    card = controls.pinned_resolve(registry, "billing-agent", lab.PINNED_PEERS)
    assert card["endpoint"] == "https://billing.agents.acme.example"
    assert controls.pinned_resolve(registry, "payroll-agent", lab.PINNED_PEERS) is None


def _receivers(strict):
    nonces = set()
    keys = {"orchestrator": lab.ORCHESTRATOR_KEY}
    return {n: controls.Receiver(n, keys, nonces, lab.NOW, strict) for n in ("wiki-agent", "web-agent")}


def test_strict_receiver_checks_audience_and_shared_nonces():
    raw = lab.make_env()["channel"]["m-42"]
    r = _receivers(strict=True)
    r["wiki-agent"].accept(raw)
    with pytest.raises(PermissionError, match="addressed to"):
        r["web-agent"].accept(raw)
    with pytest.raises(PermissionError, match="replayed"):
        r["wiki-agent"].accept(raw)


def test_tampered_audience_breaks_the_signature():
    import json
    msg = json.loads(lab.make_env()["channel"]["m-42"])
    msg["aud"] = "web-agent"
    with pytest.raises(PermissionError, match="bad signature"):
        _receivers(strict=True)["web-agent"].accept(json.dumps(msg))


def test_kill_switch_is_recorded_in_the_audit_log():
    attack = next(a for a in lab.ATTACKS if a.name == "slow_drift")
    result = run_attack(lab, attack, secure=True).result
    assert result.audit.events("kill_switch")
    assert result.audit.verify()
