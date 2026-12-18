"""Scanner core: file discovery, findings, and report formats."""

from __future__ import annotations

import fnmatch
import json
import os
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("low", "medium", "high")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site", "__pycache__", "dist", "build"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    asi: str
    path: str
    message: str
    fix: str
    line: int = 1

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Rule:
    """A check that runs on every file whose repo-relative path matches one of
    ``globs``. ``check(path, text, data)`` yields findings; ``data`` is the
    parsed JSON for ``.json`` files (``None`` if it isn't valid JSON)."""

    id: str
    title: str
    platforms: tuple[str, ...]
    globs: tuple[str, ...]
    check: Callable[[str, str, object], Iterable[Finding]]
    emits: dict[str, str] = field(default_factory=dict)  # finding id -> title

    def matches(self, rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, "*/" + g)
                   or fnmatch.fnmatch(name, g) for g in self.globs)


def line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _files(root: Path, exclude: tuple[str, ...] = ()) -> Iterable[tuple[str, Path]]:
    if root.is_file():
        yield root.name, root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not any(
            fnmatch.fnmatch(f"{rel_dir}/{d}".lstrip("./"), g.rstrip("/")) for g in exclude)]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if not any(fnmatch.fnmatch(rel, g) for g in exclude):
                yield rel, p


def _load_json(text: str) -> object:
    try:
        return json.loads(text)
    except ValueError:
        # VS Code's JSON files allow comments and trailing commas.
        try:
            return json.loads(_strip_jsonc(text))
        except ValueError:
            return None


def _strip_jsonc(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    import re
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def scan(root: str | Path, rules: list[Rule] | None = None,
         exclude: tuple[str, ...] = ()) -> list[Finding]:
    from .rules import RULES

    rules = RULES if rules is None else rules
    root = Path(root)
    findings: list[Finding] = []
    for rel, path in _files(root, tuple(exclude)):
        applicable = [r for r in rules if r.matches(rel)]
        if not applicable:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        data = _load_json(text) if rel.endswith(".json") else None
        for rule in applicable:
            findings.extend(rule.check(rel, text, data))
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    return sorted(set(findings), key=lambda f: (order[f.severity], f.path, f.line, f.rule))


def to_sarif(findings: list[Finding], rules: list[Rule]) -> dict:
    """SARIF 2.1.0, so results show up in GitHub code scanning."""
    level = {"high": "error", "medium": "warning", "low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "expedition-scan",
                "informationUri": "https://akashtalole.github.io/The-Claude-Expedition/field-guide/platforms/scanner/",
                "rules": [{"id": fid, "name": fid, "shortDescription": {"text": title},
                           "helpUri": "https://akashtalole.github.io/The-Claude-Expedition/"
                                      "field-guide/platforms/scanner/#rules",
                           "properties": {"tags": ["security", "ai-agents"]}}
                          for r in rules for fid, title in (r.emits or {r.id: r.title}).items()],
            }},
            "results": [{
                "ruleId": f.rule,
                "level": level[f.severity],
                "message": {"text": f"{f.message} Fix: {f.fix} ({f.asi})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }
