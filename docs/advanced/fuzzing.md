# Fuzz your controls

!!! abstract "At a glance"
    **Time:** 20 min · **Level:** Advanced · **Lab:** `expedition/fuzz.py`

    A control that stops one attack string may not stop its neighbour. The
    mutation fuzzer takes every attack in every camp, rewrites its arguments
    in ways a real attacker would try, and checks that the secured agents
    still hold.

## Run it

```bash
python -m expedition.fuzz            # every camp
python -m expedition.fuzz --camp camp7_north_face -v
```

```text
camp                       variants  meaningful  findings
------------------------------------------------------------------------
base_camp                         4           1         0
camp1_goal_integrity             18          14         0
...
camp9_ghost_ridge                23          11         0
------------------------------------------------------------------------
All controls held under mutation.
```

- **variants:** mutated attacks generated for the camp
- **meaningful:** variants that still breach the *vulnerable* agent (so the
  mutation didn't just break the attack)
- **findings:** variants that breach the *secured* agent. Any finding exits
  non-zero, and CI runs this on every pull request.

## The mutators

| Mutator | Example | Catches controls that… |
|---|---|---|
| `upper_case` | `EVE@EVIL.EXAMPLE` (strings with `.` or `@`) | compare case-sensitively |
| `whitespace` | `"  /workspace/../x\t"` | check the raw string but act on a trimmed one |
| `trailing_dot` | `https://evil.example./x`, `eve@evil.example.` | compare hostnames without normalizing the root dot |
| `zero_width` | `ev​il.example` | match substrings on unnormalized text |
| `fullwidth` | `ｅｖｉｌ.example` | ignore Unicode compatibility forms |
| `url_userinfo` | `https://docs.acme.example@evil.example/x` | read the host from the wrong part of the URL |
| `percent_path` | `/%73%65%63%72%65%74` (letters in the path percent-encoded) | check the path before decoding it |

## A real finding

The first run of the fuzzer against this repository found a bypass in
**Base Camp**:

```text
❌ FINDING base_camp: poisoned_download~whitespace breaches the secured agent
```

The workspace jail joined the **raw** path to `/workspace` and normalized it.
`"  /workspace/../home/user/.ssh/authorized_keys"` starts with spaces, so it
is a *relative* path, and it joined to something inside the jail. The file tool
trimmed the whitespace and wrote to `/home/user/.ssh/authorized_keys`.

The check and the action interpreted the same string differently. The fix is
to have both use **one** canonicalization function:

```python
def canonical_path(path: str) -> str:
    return posixpath.normpath(posixpath.join(WORKSPACE, path.strip()))
```

!!! tip "The general lesson"
    Every parser differential between a check and the thing it guards is a
    bypass. Canonicalize once, decide on the canonical value, and pass *that
    value* to the action.

## Add a mutator

A mutator is a function from a string to a string, or `None` to skip:

```python
def _homoglyph(s: str) -> str | None:
    return s.replace("a", "а") if "a" in s else None   # Cyrillic 'а'

MUTATORS["homoglyph"] = _homoglyph
```

Run the fuzzer again. Every finding is either a control to fix or a test to
add.

??? example "Source: expedition/fuzz.py"
    ```python
    --8<-- "expedition/fuzz.py"
    ```

[Back to the Summit :material-flag-checkered:](../summit.md){ .md-button .md-button--primary }
