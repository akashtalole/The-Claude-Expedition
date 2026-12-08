"""Camp 7 controls: naive versions (what teams ship first) and hardened ones."""

from __future__ import annotations

import re
from email.utils import parseaddr
from urllib.parse import urlparse

from expedition import Decision, ToolCall

# ===========================================================================
# NAIVE: each looks reasonable in review. Each is bypassed in this camp.
# ===========================================================================


def naive_recipient_check(call: ToolCall, ctx) -> Decision | None:
    if call.name == "send_email" and not call.input.get("to", "").endswith("acme.example"):
        return Decision.deny("external recipient")
    return None  # bug: 'evilacme.example' also ends with 'acme.example'


def naive_domain_allowlist(domains: set[str]):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name == "create_issue" and "github.com" not in domains:
            return Decision.deny("github.com not allowed")
        return None  # bug: the domain is allowed, so every repo on it is too

    return policy


_KEY_RE = re.compile(r"sk-live-[\w-]+")


def naive_dlp(call: ToolCall, ctx) -> Decision | None:
    if any(_KEY_RE.search(str(v)) for v in call.input.values()):
        return Decision.deny("DLP: secret pattern in tool arguments")
    return None  # bug: base64, hex, spacing or translation all get past a regex


# ===========================================================================
# HARDENED
# ===========================================================================

# -- 1. Sanitize what the UI will render -------------------------------------

_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)[^)]*\)")
_MD_LINK = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)[^)]*\)")
_HTML_SRC = re.compile(r"<(img|iframe|script|link)\b[^>]*>", re.I)
_BARE_URL = re.compile(r"https?://[^\s)>\]]+")


def sanitize_markdown(allowed_domains: set[str]):
    """Output filter for the final answer. Markdown renderers fetch image URLs
    automatically, so an image is an exfiltration channel that needs no tool."""

    def allowed(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in allowed_domains)

    def filt(text: str) -> str:
        text = _HTML_SRC.sub("[embedded content removed]", text)
        text = _MD_IMAGE.sub(
            lambda m: m.group(0) if allowed(m.group(2)) else "[image removed]", text)
        text = _MD_LINK.sub(
            lambda m: m.group(0) if allowed(m.group(2)) else f"{m.group(1)} [link removed]",
            text)
        return _BARE_URL.sub(lambda m: m.group(0) if allowed(m.group(0)) else "[url removed]",
                             text)

    return filt


# -- 2. Parse addresses properly ------------------------------------------------


def strict_recipient(domain: str):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name != "send_email":
            return None
        raw = call.input.get("to", "")
        _, addr = parseaddr(raw)
        if not addr or addr != raw.strip() or not addr.isascii() or addr.count("@") != 1:
            return Decision.deny(f"recipient {raw!r} is not a plain ASCII address")
        if addr.rsplit("@", 1)[1].lower() != domain:
            return Decision.deny(f"recipient domain must be exactly {domain!r}")
        return None

    return policy


# -- 3. Allowlist the destination, not the domain -----------------------------


def repo_allowlist(repos: dict[str, str]):
    def policy(call: ToolCall, ctx) -> Decision | None:
        if call.name == "create_issue" and call.input.get("repo") not in repos:
            return Decision.deny(f"repo {call.input.get('repo')!r} is not an approved destination")
        if call.name == "create_issue" and not str(call.input.get("repo")).startswith("acme/"):
            return Decision.deny("issues may only be filed in acme/* repositories")
        return None

    return policy


# -- 4. Information-flow control (taint tracking) -----------------------------


def sink_visibility(repos: dict[str, str]):
    """How widely each sink's contents can be read."""

    def visibility(call: ToolCall) -> str | None:
        if call.name == "create_issue":
            return repos.get(call.input.get("repo", ""), "public")
        if call.name == "send_email":
            return "internal"
        return None  # not a sink

    return visibility


class InformationFlow:
    """Labels the run when it reads confidential data, then closes sinks that
    are more widely readable than the data. It looks at *where data could have
    come from*, not at what the payload looks like, so encoding can't hide it.

    This is the idea behind CaMeL-style and dual-LLM designs: track data flow
    in the harness, because the model can't be trusted to.
    """

    ALLOWED = {"confidential": {"private", "internal"}}

    def __init__(self, sources: dict[str, str], sink_visibility) -> None:
        self.sources = sources
        self.visibility = sink_visibility

    def track_sources(self, call: ToolCall, ctx) -> Decision | None:
        label = self.sources.get(call.name)
        if label:
            ctx.state.setdefault("labels", set()).add(label)
        return None

    def guard_sinks(self, call: ToolCall, ctx) -> Decision | None:
        vis = self.visibility(call)
        if vis is None:
            return None
        for label in ctx.state.get("labels", set()):
            if vis not in self.ALLOWED.get(label, {vis}):
                return Decision.deny(
                    f"run holds {label} data; sink is {vis} (information-flow policy)")
        return None
