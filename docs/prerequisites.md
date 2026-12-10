# Prerequisites

You can do the core expedition on a laptop, offline, in about **3 to 4 hours**. Allow
another 2 to 2.5 hours for the [Advanced Routes](advanced/index.md).

## You need

| Tool | Version | Why |
|---|---|---|
| Python | 3.10+ | Runs the labs |
| Git | any | Clone the repository |
| A terminal and an editor | any | VS Code works well |

No prior security background is needed. You should be comfortable reading
Python.

## Optional: live mode

By default a **scripted attacker** drives every agent. To rerun the exploits
against Claude itself:

1. Install the SDK: `pip install -r requirements.txt`
2. Sign in, either with `ant auth login` or by setting `ANTHROPIC_API_KEY`
3. Add `--live` to any lab command

Live runs call `claude-opus-5-5` and cost a few cents per camp.

!!! note "Why the scripted attacker is the default"
    Claude often resists the injections in these labs on its own. That is
    good, but it is also why it would be a weak test. The scripted model acts
    out what a fully steered model would do, so you can see your controls hold
    even when the model's judgment fails.

## Set up

```bash
git clone https://github.com/akashtalole/The-Claude-Expedition.git
cd The-Claude-Expedition
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Check your gear:

```bash
python -m pytest -q          # 120 passed
python -m camps.summit       # all secured agents hold
```

## Layout

```text
expedition/          shared harness: agent loop, policies, audit log, guards
camps/
  base_camp/         lab.py (agent + attacks)
  camp1_goal_integrity/
    lab.py           tools, vulnerable + secure agent, attacks
    controls.py      the defenses you study and extend
  ...
  summit/            scoreboard across all camps
docs/                this site (MkDocs Material)
skills/              Claude Code skill: agentic security review
tests/               every attack vs. every agent, and unit tests for controls
```

## Run the docs locally

```bash
pip install -r requirements-docs.txt
mkdocs serve
```
