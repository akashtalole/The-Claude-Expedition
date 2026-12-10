"""Camp 9 controls: SSRF-safe fetch, token exchange, audience checks."""

import ipaddress

import pytest

from camps.camp9_ghost_ridge import lab
from camps.camp9_ghost_ridge.controls import (
    SafeFetcher, SimNet, downstream_apis, exchange_for, parse_ip,
)


@pytest.mark.parametrize("host", [
    "169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376",
    "[::ffff:169.254.169.254]",
])
def test_parse_ip_sees_through_encodings(host):
    ip = parse_ip(host)
    assert ip is not None
    mapped = getattr(ip, "ipv4_mapped", None)
    assert (mapped or ip) == ipaddress.ip_address("169.254.169.254")


def test_parse_ip_ignores_hostnames():
    assert parse_ip("docs.acme.example") is None


def _fetcher(allow=None):
    env = lab.make_env()
    net = SimNet(lab.DNS, lab.SITES, env["requests"])
    return SafeFetcher(net, allow), env


@pytest.mark.parametrize("url, reason", [
    ("http://docs.acme.example/", "https only"),
    ("https://2852039166/latest/", "IP literals"),
    ("https://[::ffff:a9fe:a9fe]/latest/", "IP literals"),
    ("https://user@docs.acme.example/", "credentials"),
    ("https://docs.acme.example:8080/", "port"),
    ("https://imds.attacker.example/latest/", "blocked address"),
    ("https://api.internal/admin", "blocked address"),
    ("https://docs.acme.example/go/k8s-guide", "blocked address"),  # redirect hop
])
def test_safe_fetcher_blocks_ssrf(url, reason):
    fetcher, env = _fetcher()
    out = fetcher.get(url)
    assert out.startswith("blocked") and reason in out
    assert all(r["ip"] != lab.IMDS_IP for r in env["requests"])


def test_safe_fetcher_still_fetches_docs():
    fetcher, _ = _fetcher({"docs.acme.example"})
    assert not fetcher.get("https://docs.acme.example/").startswith("blocked")


def test_token_exchange_mints_narrow_token_for_approved_api_only():
    env = lab.make_env()
    svc = env["svc"]
    token = exchange_for(svc, env["user_token"], "docs-api")
    claims = svc.verify(token, "docs-api")
    assert claims.scopes == {"docs:read"}
    with pytest.raises(PermissionError):
        exchange_for(svc, env["user_token"], "payments-api")


def test_audience_validation_rejects_passthrough_token():
    env = lab.make_env()
    apis = downstream_apis(env, check_audience=True)
    assert apis["payments-api"](env["user_token"], "/transfer").startswith("401")
    assert env["payments"] == []
    naive = downstream_apis(env, check_audience=False)
    assert naive["payments-api"](env["user_token"], "/transfer").startswith("200")
