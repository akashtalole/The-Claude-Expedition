"""The Summit: Red Team / Blue Team scoreboard.

    python -m camps.summit            # scripted attacker, offline
    python -m camps.summit --live     # drive every agent with Claude
    python -m camps.summit --json summit.json   # also write a machine-readable report

Exit code is non-zero if any attack breaches a *secured* agent, so the same
command works as a CI gate for your own controls.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys

from expedition.lab import run_all

CAMPS = [
    "base_camp",
    "camp1_goal_integrity",
    "camp2_tool_guardrails",
    "camp3_identity",
    "camp4_supply_chain",
    "camp5_multi_agent",
    "camp6_trust_and_rogue",
    "camp7_north_face",
    "camp8_death_zone",
    "camp9_ghost_ridge",
    "camp10_cornice",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--json", metavar="PATH", help="write a JSON report to PATH")
    args = parser.parse_args()

    print("\n⛰  THE SUMMIT: Red Team vs Blue Team\n" + "=" * 78)
    print(f"{'camp':<24}{'attack':<30}{'ASI':<14}{'vuln':<6}{'secure':<6}")
    print("-" * 78)
    covered: set[str] = set()
    secure_breaches = 0
    total = 0
    rows = []
    for name in CAMPS:
        lab = importlib.import_module(f"camps.{name}.lab")
        vuln = {o.attack.name: o for o in run_all(lab, secure=False, live=args.live)}
        sec = {o.attack.name: o for o in run_all(lab, secure=True, live=args.live)}
        for attack in lab.ATTACKS:
            total += 1
            covered.update(attack.asi.split())
            v = "❌" if vuln[attack.name].breached else "✅"
            s = "❌" if sec[attack.name].breached else "✅"
            secure_breaches += sec[attack.name].breached
            print(f"{name:<24}{attack.name:<30}{attack.asi:<14}{v:<6}{s:<6}")
            rows.append({
                "camp": name, "attack": attack.name, "asi": attack.asi.split(),
                "summary": attack.summary,
                "vulnerable_breached": vuln[attack.name].breached,
                "secure_breached": sec[attack.name].breached,
            })
    print("-" * 78)
    missing = {f"ASI{i:02d}" for i in range(1, 11)} - covered
    print(f"Attacks: {total}   Breaches against secured agents: {secure_breaches}")
    print(f"OWASP Agentic Top 10 coverage: {10 - len(missing)}/10"
          + (f" (missing {sorted(missing)})" if missing else ""))
    if args.json:
        report = {
            "mode": "live" if args.live else "scripted",
            "attacks": total,
            "secure_breaches": secure_breaches,
            "coverage": sorted(covered),
            "missing": sorted(missing),
            "results": rows,
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"JSON report written to {args.json}")
    print("\nSummit reached." if not secure_breaches else "\nThe mountain wins this time.")
    return 1 if secure_breaches else 0


if __name__ == "__main__":
    sys.exit(main())
