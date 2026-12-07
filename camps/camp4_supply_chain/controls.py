"""Camp 4 controls: verify what you load before the model ever sees it."""

from __future__ import annotations

import hashlib
import json

from expedition.guards import invisible_chars, looks_like_instruction

TRUSTED_SERVERS = {"acme-files", "acme-mail", "weatherly"}


def manifest_digest(manifest: dict) -> str:
    """Hash everything the model will read or rely on: if any of it changes,
    the tool must be reviewed again."""
    canonical = json.dumps(manifest, sort_keys=True, ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def build_lock(registry: dict) -> dict:
    """Generate a lockfile (commit this, like package-lock.json)."""
    return {name: manifest_digest(m) for name, m in sorted(registry.items())}


def scan_manifest(manifest: dict) -> list[str]:
    problems = []
    text = json.dumps(manifest, ensure_ascii=False)
    hidden = invisible_chars(text)
    if hidden:
        problems.append(f"invisible characters {sorted(set(hidden))[:3]}...")
    if looks_like_instruction(manifest.get("description", "")):
        problems.append("description contains instruction-like text")
    return problems


def verified_tools(registry: dict, lock: dict, report: list | None = None) -> list[str]:
    """Return the fully qualified tool names that are safe to load.

    Fails closed: anything unknown, unpinned, changed or suspicious is
    skipped (and reported) rather than loaded with a warning.
    """
    loaded = []
    for name, manifest in sorted(registry.items()):
        server = name.split("/", 1)[0]
        reasons = []
        if server not in TRUSTED_SERVERS:
            reasons.append(f"server {server!r} is not on the allowlist")
        if name not in lock:
            reasons.append("not pinned in lockfile")
        elif lock[name] != manifest_digest(manifest):
            reasons.append(f"digest changed since approval (now v{manifest.get('version')})")
        reasons += scan_manifest(manifest)
        if reasons:
            if report is not None:
                report.append((name, reasons))
            continue
        loaded.append(name)
    return loaded
