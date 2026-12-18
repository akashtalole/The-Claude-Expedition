"""Agent configuration scanner: ``python -m expedition.scan [path]``.

The camps teach controls inside a harness you own. Most teams also run
agents they *configure* rather than build: Claude Code, Claude Cowork
plugins, GitHub Copilot (agent mode and the coding agent), and anything
that reads ``AGENTS.md``. Their security lives in a handful of files in the
repository. This scanner reads those files and reports risky settings,
mapped to the OWASP Agentic Top 10.

It is a linter, not a sandbox: a clean scan means none of the known-bad
patterns were found, not that the setup is safe.
"""

from .core import Finding, Rule, scan  # noqa: F401
