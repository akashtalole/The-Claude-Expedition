# Contributing

Contributions are welcome: new attacks, stronger controls, clearer
explanations and translations.

## Add an attack

1. Add an `Attack(...)` to the camp's `ATTACKS` list in `camps/<camp>/lab.py`.
2. It must **breach** the vulnerable agent and be **defended** by the secure one.
   `tests/test_camps.py` checks both automatically.
3. If it breaches the secure agent, that's a finding. Open an issue or
   send a fix to `controls.py`.

## Add a control

- Prefer deterministic controls (allowlists, signatures, scopes) over pattern matching.
- Keep the legitimate task working. Every camp has at least one benign call
  that must still succeed.
- Add a unit test to `tests/test_controls.py`.

## Docs

```bash
pip install -r requirements-docs.txt
mkdocs serve          # http://127.0.0.1:8000
mkdocs build --strict # what CI runs
```

Code shown under "Full solution" is pulled straight from the source files with
`pymdownx.snippets`, so it can't drift from the code.

## Checks

```bash
python -m pytest -q
python -m camps.summit
mkdocs build --strict
```

## Code of conduct

Be kind. The techniques here are for building defenses and for authorized
testing of systems you own or have permission to test.
