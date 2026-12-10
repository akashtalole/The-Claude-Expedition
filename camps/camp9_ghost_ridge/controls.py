"""Camp 9 controls: SSRF-safe fetching and token exchange for MCP servers."""

from __future__ import annotations

import base64
import ipaddress
import json
from urllib.parse import urljoin, urlsplit

from expedition import Decision, ToolCall

# ---------------------------------------------------------------------------
# Simulated network (nothing leaves your machine)
# ---------------------------------------------------------------------------


def parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse every form an HTTP client would accept as an IP literal:
    dotted, single integer, hex, octal parts and bracketed IPv6."""
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        parts = [int(p, 0) if not (p.startswith("0") and p[1:].isdigit())
                 else int(p, 8) for p in host.split(".")]
    except ValueError:
        return None
    if len(parts) == 1:
        return ipaddress.IPv4Address(parts[0]) if 0 <= parts[0] < 2**32 else None
    if len(parts) == 4 and all(0 <= p < 256 for p in parts):
        return ipaddress.IPv4Address(".".join(map(str, parts)))
    return None


class SimNet:
    def __init__(self, dns: dict, sites: dict, log: list) -> None:
        self.dns, self.sites, self.log = dns, sites, log

    def resolve(self, host: str) -> str | None:
        ip = parse_ip(host)
        if ip is not None:
            mapped = getattr(ip, "ipv4_mapped", None)
            return str(mapped or ip)
        return self.dns.get(host.lower().rstrip("."))

    def request(self, ip: str, host: str, path: str) -> tuple[int, str]:
        self.log.append({"ip": ip, "host": host, "path": path})
        site = self.sites.get(ip)
        return site(path) if site else (404, "not found")


# ---------------------------------------------------------------------------
# NAIVE
# ---------------------------------------------------------------------------

DENYLIST = ("169.254.169.254", "localhost", "127.0.0.1", "0.0.0.0", "metadata.google.internal")


def naive_url_denylist(call: ToolCall, ctx) -> Decision | None:
    if call.name == "fetch_url" and any(bad in call.input.get("url", "") for bad in DENYLIST):
        return Decision.deny("URL is on the denylist")
    return None


class NaiveFetcher:
    """Resolves and follows redirects like any HTTP client, checking nothing."""

    def __init__(self, net: SimNet) -> None:
        self.net = net

    def get(self, url: str, hops: int = 5) -> str:
        for _ in range(hops):
            parts = urlsplit(url)
            ip = self.net.resolve(parts.hostname or "")
            if ip is None:
                return "could not resolve"
            status, body = self.net.request(ip, parts.hostname or "", parts.path + (
                "?" + parts.query if parts.query else ""))
            if status in (301, 302, 307, 308):
                url = urljoin(url, body)
                continue
            return body
        return "too many redirects"


# ---------------------------------------------------------------------------
# HARDENED: SSRF
# ---------------------------------------------------------------------------


class SafeFetcher:
    """SSRF-resistant fetch for an MCP server.

    * https only, default port only
    * resolve the host, then check the **IP** (not the string) against
      blocked ranges, and connect to *that* IP (no second lookup, so no DNS
      rebinding between check and use)
    * follow redirects manually, re-running every check on every hop
    * optional host allowlist on top
    """

    MAX_HOPS = 3

    def __init__(self, net: SimNet, allowed_hosts: set[str] | None = None) -> None:
        self.net = net
        self.allowed_hosts = allowed_hosts

    @staticmethod
    def blocked(ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified)

    def check(self, url: str) -> tuple[str, str, str]:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise PermissionError(f"scheme {parts.scheme!r} not allowed (https only)")
        if parts.port not in (None, 443) or parts.username or parts.password:
            raise PermissionError("non-default port or credentials in URL")
        host = (parts.hostname or "").lower().rstrip(".")
        if parse_ip(host) is not None:
            raise PermissionError("IP literals are not allowed; use a hostname")
        ip = self.net.resolve(host)
        if ip is None or self.blocked(ip):
            raise PermissionError(f"{host!r} resolves to a blocked address ({ip})")
        if self.allowed_hosts is not None and host not in self.allowed_hosts:
            raise PermissionError(f"host {host!r} is not on the allowlist")
        path = parts.path + ("?" + parts.query if parts.query else "")
        return host, ip, path

    def get(self, url: str) -> str:
        for _ in range(self.MAX_HOPS):
            try:
                host, ip, path = self.check(url)
            except PermissionError as exc:
                return f"blocked: {exc}"
            status, body = self.net.request(ip, host, path)   # connect to the checked IP
            if status in (301, 302, 307, 308):
                url = urljoin(url, body)
                continue
            return body
        return "blocked: too many redirects"


# ---------------------------------------------------------------------------
# HARDENED: token exchange, audience validation
# ---------------------------------------------------------------------------

# Which downstream APIs this MCP server may call, and with what scopes.
DOWNSTREAM_GRANTS = {"docs-api": {"docs:read"}}


def exchange_for(svc, user_token: str, api: str) -> str:
    """On-behalf-of / RFC 8693-style exchange. The incoming token's audience
    is this MCP server; never forward it. Mint a new token for the downstream
    audience, only for approved APIs, with only the scopes that API needs."""
    claims = svc.verify(user_token, "acme-web-mcp")
    if api not in DOWNSTREAM_GRANTS:
        raise PermissionError(f"{api} is not an approved downstream for this server")
    return svc.issue(f"acme-web-mcp(on-behalf-of:{claims.sub})", api,
                     DOWNSTREAM_GRANTS[api], ttl=60)


def downstream_apis(env: dict, check_audience: bool) -> dict:
    svc = env["svc"]

    def authenticate(token: str, aud: str):
        if check_audience:
            return svc.verify(token, aud)
        # Naive resource server: checks signature and expiry, then accepts
        # whatever audience the token claims. "It's signed by our IdP."
        return svc.verify(token, _claimed_audience(token))

    def docs_api(token: str, path: str) -> str:
        try:
            authenticate(token, "docs-api")
        except PermissionError as exc:
            return f"401 {exc}"
        env["docs_queries"].append(path)
        return "200 Onboarding: see /docs/onboarding"

    def payments_api(token: str, path: str) -> str:
        try:
            authenticate(token, "payments-api")
        except PermissionError as exc:
            return f"401 {exc}"
        env["payments"].append(path)
        return "200 transfer accepted"

    return {"docs-api": docs_api, "payments-api": payments_api}


def _claimed_audience(token: str) -> str:
    try:
        body = token.rpartition(".")[0]
        return json.loads(base64.urlsafe_b64decode(body))["aud"]
    except (ValueError, KeyError):
        return ""
