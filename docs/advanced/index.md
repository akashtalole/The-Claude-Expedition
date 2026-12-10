# Advanced Routes

You reached the Summit. Above it, the air gets thin.

The advanced routes start from where most teams actually are: **the controls
from Camps 1 to 6 are already in place**, written the way they usually are the
first time. Each attack gets past them without breaking a single per-call
rule, and you replace them with controls that hold.

!!! warning "Prerequisites"
    Finish [Camps 1 to 6](../camps/camp-1-goal-integrity.md) first. These routes
    assume you know the harness, policies and approvals.

| Route | Theme | Risks | What gets past the naive controls |
|---|---|---|---|
| [Camp 7: The North Face](camp-7-north-face.md) | Covert exfiltration | ASI01, ASI02 | Markdown images, look-alike domains, allowed domains, encoded payloads |
| [Camp 8: The Death Zone](camp-8-death-zone.md) | Composition and time | ASI03, ASI05, ASI06, ASI08, ASI09 | Write-then-run, approval replay, budget splitting, sleeper memory |
| [Camp 9: Ghost Ridge](camp-9-ghost-ridge.md) | The MCP server side | ASI02, ASI03 | Encoded IPs, DNS to internal, open redirects, token passthrough |
| [Camp 10: The Cornice](camp-10-cornice.md) | Trust after day one | ASI04, ASI07, ASI10 | MCP rug pull, self-signed agent cards, cross-agent replay, slow drift |
| [Fuzz your controls](fuzzing.md) | Mutation testing | all | Case, whitespace, trailing dots, zero-width, fullwidth, userinfo, percent-encoding |

## Five lessons from the high routes

1. **Per-call checks miss sequences.** Writing a file is fine and running
   `python3` is fine; writing a file and then running it isn't. Controls need
   memory across the run.
2. **Denylists lose to patient attackers.** Regexes for "bad-looking" text
   lose to base64, paraphrase or "dot help". Allowlists, schemas and
   information-flow labels don't care what the payload looks like.
3. **Decisions go stale.** An approval, a budget or a review is tied to a
   specific moment and specific arguments. Bind it to both, or it becomes a
   blank check.
4. **Check and act on the same value.** If the guard and the tool parse a
   string differently (an IP, a host, a path), the gap between them is a
   bypass. Canonicalize once and pass the canonical value on.
5. **Verified once is not verified.** Tool definitions change mid-session,
   signed messages get replayed to new recipients. Re-verify on change, and
   bind every credential and message to its audience.

```bash
python -m camps.camp7_north_face --both
python -m camps.camp8_death_zone --both
python -m camps.camp9_ghost_ridge --both
python -m camps.camp10_cornice --both
python -m camps.summit          # now 39 attacks
python -m expedition.fuzz       # mutate every attack; secured agents must hold
```
