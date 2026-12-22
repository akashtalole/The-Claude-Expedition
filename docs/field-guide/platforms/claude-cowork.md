# Claude Cowork

Cowork is Claude working as an agent on your behalf: in folders you connect,
in connectors such as Gmail, Google Drive, Microsoft 365 and Slack, in a
browser, through plugins, and on schedules. It reaches more systems than a
coding agent, and the people using it are often not engineers.

!!! warning "Check against current docs"
    Everything below comes from Anthropic's published guidance as of December
    2026. Cowork changes quickly. Before you set a policy, check
    [Using Cowork safely](https://support.claude.com/en/articles/13364135-using-cowork-safely)
    and [Computer use safety](https://support.claude.com/en/articles/14128542-computer-use-safety).

## What Cowork can reach

| Surface | What it can do | Main risks |
|---|---|---|
| **Connected folders** | Read, create, edit and (with a prompt) delete files in folders you choose | ASI02 destructive actions, ASI06 poisoned documents |
| **Connectors** | Act in Gmail, Drive, Microsoft 365, Slack and others with your access | ASI01 hijack via email or docs, ASI03 acting with your full identity |
| **Built-in browser** | A separate browser with no access to your tabs or saved passwords; logins imported site by site | ASI01 injected web pages |
| **Claude in Chrome** | Acts in your real browser with your signed-in accounts | ASI01, ASI03: every logged-in site is in reach |
| **Computer use** | Clicks, types and opens apps; can change files outside connected folders through those apps | ASI02, ASI05: no sandbox between Claude and your apps |
| **Plugins** | Bundle skills, connectors, sub-agents and local MCP servers | ASI04: a plugin's local MCP server runs with your user's permissions |
| **Scheduled tasks** | Run in the cloud, even when your computer is off | ASI08, ASI09: nobody is watching when it runs |

Anthropic describes when prompt injection succeeds: Claude reads content
from **outside your trust boundary** *and* can take actions that **could
compromise you**. That is the [lethal trifecta](../start-here.md#4-break-the-lethal-trifecta)
again. Every control below removes one side of it.

## Isolation: what it does and doesn't cover

- Cloud sessions run in an isolated, temporary environment that can't reach
  your home or company network, and is deleted after 30 days.
- Isolation **doesn't limit what Claude reads or does** through connectors or
  the browser. A connector with send rights can still send.
- Computer use has **no sandbox** between Claude and your applications.
  Clicking a link in one app can open a browser, even if Claude has no
  permission for that browser.
- Per Anthropic's guidance, network egress settings don't apply to web fetch,
  web search, artifacts or MCP connectors, including Claude in Chrome. Don't
  treat egress settings as your exfiltration control.

## Approvals

| Mode | What happens | Use it for |
|---|---|---|
| **Manually approve** | You approve actions | Sensitive files, new tools, anything hard to undo |
| **Automatically approve** | Claude screens actions, but connector tools you set to "Always allow" are only screened if marked destructive | Routine, reversible work in a dedicated folder |
| **Skip all approvals** | Nothing checks actions | Throwaway folders with backups. Never with connectors that can send or delete |

A few more defaults to know:

- Claude asks before permanently deleting files in connected folders. This
  doesn't cover computer use.
- Computer use asks per app. An approval lasts until 2 hours of non-use or 24
  hours at most. Browsers and trading apps are view-only, and terminals and
  editors accept clicks but not typing.
- Press **Stop** (or **Esc** when Claude controls the screen) to halt a run.

!!! tip "The Camp 6 and Camp 8 lessons apply"
    "Always allow" is an approval that never expires
    ([`approval_replay`](../../advanced/camp-8-death-zone.md)). Keep it for
    read-only connector tools. For anything that sends, deletes or pays, use
    per-call approval, and read the card: it should show the real recipient,
    amount and target ([Camp 6](../../camps/camp-6-trust-and-rogue.md)).

## Admin controls (Team and Enterprise)

| Control | Where it helps |
|---|---|
| Turn Cowork off for the organization, or allow it per group with custom roles (SCIM groups) | Limit who has an agent at all (ASI03) |
| Restrict each MCP connector's actions org-wide, for example read-only | Least privilege for connectors (ASI02, ASI03) |
| Private plugin marketplaces; choose which plugins each team can use; provision per user | Supply chain (ASI04) |
| Scan skills and plugins for malicious content at install (Enterprise) | Supply chain (ASI04) |
| Turn off web search, Claude in Chrome, or the built-in browser | Remove untrusted input sources (ASI01) |
| Computer use is off by default on Team and Enterprise until an owner enables it | Remove the unsandboxed action surface (ASI05) |
| OpenTelemetry events for tool and connector calls, files touched, skills used, and whether each action was approved manually or automatically | Detection and audit (ASI10) |
| Group spend limits and usage analytics | Runaway cost (ASI08) |

## Recommended baseline

=== "For everyone"

    - [ ] Give Cowork a **dedicated working folder** with backups. Don't connect
          folders that hold credentials, financial or medical records.
    - [ ] Use **Manually approve** for anything that sends, deletes, pays or
          publishes.
    - [ ] Block sensitive apps (banking, health) for computer use, and don't use
          it for financial, legal or medical accounts.
    - [ ] Install plugins only from your organization's marketplace or verified
          publishers, and read what each one requests.
    - [ ] Scheduled tasks: name the exact sites and folders they may use, avoid
          irreversible actions, and review each run's output.

=== "For admins"

    - [ ] Enable Cowork per group, not org-wide on day one.
    - [ ] Set connector actions to read-only by default. Allow write actions
          per connector and per group.
    - [ ] Run a private plugin marketplace, and turn on install-time scanning.
    - [ ] Leave computer use off unless a group has a clear need.
    - [ ] Send Cowork's OpenTelemetry events to your SIEM. Alert on
          auto-approved destructive actions and on new connectors or plugins.
    - [ ] Set group spend limits.

=== "For plugin authors"

    - [ ] Scan your plugin with `python -m expedition.scan path/to/plugin`
          ([scanner](scanner.md)): pinned MCP servers, no inline secrets, no
          hidden instructions in skills.
    - [ ] Ask for the fewest connector actions the plugin needs.
    - [ ] Treat everything your skills read (email, documents, web pages) as
          untrusted data, not instructions.

## Map to the workshop

| Cowork risk | Workshop lab |
|---|---|
| Poisoned email or document steers the agent | [Camp 1](../../camps/camp-1-goal-integrity.md), [Camp 7](../../advanced/camp-7-north-face.md) |
| Connector deletes or sends more than asked | [Camp 2](../../camps/camp-2-tool-guardrails.md), [Camp 8](../../advanced/camp-8-death-zone.md) |
| Malicious or changed plugin | [Camp 4](../../camps/camp-4-supply-chain.md), [Camp 10](../../advanced/camp-10-cornice.md) |
| "Always allow" reused for something else | [Camp 8](../../advanced/camp-8-death-zone.md) |
| Unattended scheduled task drifts | [Camp 6](../../camps/camp-6-trust-and-rogue.md), [Camp 10](../../advanced/camp-10-cornice.md) |

Sources: [Using Cowork safely](https://support.claude.com/en/articles/13364135-using-cowork-safely),
[Computer use safety](https://support.claude.com/en/articles/14128542-computer-use-safety),
[Cowork for enterprise](https://claude.com/resources/articles/cowork-for-enterprise),
[Cowork plugins across the enterprise](https://claude.com/resources/articles/cowork-plugins-across-enterprise),
[Cowork built-in browser](https://claude.com/resources/articles/cowork-built-in-browser).
