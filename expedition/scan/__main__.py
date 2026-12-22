"""python -m expedition.scan [PATH] [--json FILE] [--sarif FILE] [--fail-on LEVEL]"""

from __future__ import annotations

import argparse
import json
import sys

from .core import SEVERITIES, scan, to_sarif
from .rules import RULES

ICON = {"high": "❌", "medium": "⚠️ ", "low": "ℹ️ "}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m expedition.scan",
        description="Scan a repository's agent configuration (Claude Code, Cowork plugins, "
                    "GitHub Copilot, AGENTS.md) for risky settings.")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--json", metavar="FILE", help="also write findings as JSON")
    p.add_argument("--sarif", metavar="FILE", help="also write SARIF for GitHub code scanning")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="exit 1 if any finding is at least this severe (default: high)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip paths matching GLOB (repeatable), e.g. examples/*")
    p.add_argument("--list-rules", action="store_true", help="print the rules and exit")
    args = p.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"\n{r.title}  ({', '.join(r.platforms)})")
            for fid, title in r.emits.items():
                print(f"  {fid:<8}{title}")
        return 0

    findings = scan(args.path, exclude=tuple(args.exclude))
    print(f"\n🔎  AGENT CONFIG SCAN: {args.path}  ({sum(len(r.emits) for r in RULES)} checks)\n" + "=" * 72)
    for f in findings:
        print(f"{ICON[f.severity]} {f.severity.upper():<7}{f.rule:<8}{f.path}:{f.line}  [{f.asi}]")
        print(f"      {f.message}")
        print(f"      fix: {f.fix}")
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    print("-" * 72)
    print(f"{len(findings)} finding(s): {counts['high']} high, {counts['medium']} medium, "
          f"{counts['low']} low")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([f.as_dict() for f in findings], fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(findings, RULES), fh, indent=2)

    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
