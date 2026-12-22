# Microsoft Copilot Studio

Copilot Studio agents are built by *makers* (often outside IT) and run in
Teams, Microsoft 365 Copilot, websites and other channels. They call Power
Platform connectors, flows, MCP servers and REST APIs. The main risks
are identity (whose credentials the agent uses) and data movement (which
connectors it can combine).

!!! warning "Check against current docs"
    Based on [Copilot Studio security and governance](https://learn.microsoft.com/microsoft-copilot-studio/security-and-governance)
    as of December 2026. Several features below are in preview.

## Secure defaults, and how they get weakened

Copilot Studio's [automatic security scan](https://learn.microsoft.com/microsoft-copilot-studio/security-scan)
warns makers before they publish if they change any of these defaults:

| Default | Weakened to | Risk |
|---|---|---|
| **Authenticate with Microsoft** | **No authentication** | Anyone with the link can use the agent ([ASI03](../asi03-identity-privilege-abuse.md)) |
| **End user credentials** for connectors and flows | **Maker-provided credentials** | Every user acts with the *maker's* access: a confused deputy ([ASI03](../asi03-identity-privilege-abuse.md), [Camp 9](../../advanced/camp-9-ghost-ridge.md)) |
| Shared with no one | Shared with **everyone in the organization** | Blast radius of a hijack grows to the whole tenant |

The maker-credentials case is [Camp 3](../../camps/camp-3-identity.md)'s
lesson in a low-code tool. The agent should act with the **user's**
permissions, so an injected instruction can't reach what the user couldn't.

## Admin controls

| Control | Use it to |
|---|---|
| **Data policies** (Power Platform admin center) | Govern authentication, knowledge sources, connectors and actions, HTTP requests, channels and triggers per environment. Block connector combinations that make an exfiltration path ([ASI01](../asi01-agent-goal-hijack.md), [ASI02](../asi02-tool-misuse.md)) |
| **Control maker credential options** | Allow only end-user credentials in an environment or environment group. Note: autonomous and scheduled agents then fail, because every tool call needs a signed-in user |
| **Safe sharing enforcement** | Block sharing or publishing agents that embed maker credentials |
| **Connector action control** and advanced connector policies | Allow only specific actions of high-privilege connectors |
| **Agent identities (Entra Agent ID)** | Connector scopes are attached to the agent's identity at publish; target them with **Conditional Access** (enforced today when the agent runs in Teams) |
| **External threat detection** (preview) | Send each proposed tool call to your own endpoint, which can block it before it runs. Like a `PreToolUse` hook, for generative orchestration only |
| **Runtime protection status** | See which agents are flagged in the Agents page |
| **Copilot credit caps** | Limit pay-as-you-go spend ([ASI08](../asi08-cascading-failures.md)) |

!!! note "Built-in prompt-injection protection"
    Microsoft states custom agents block user prompt-injection (UPIA) and
    cross-domain prompt injection (XPIA) at runtime. Treat that as one layer.
    The workshop's point holds: controls that don't depend on the model
    (credentials, data policies, tool allowlists) are what stop the damage
    when detection misses.

## Baseline checklist

- [ ] Data policies require authentication and block risky connector combinations per environment.
- [ ] Makers can only choose **end-user credentials**, except in a separate, reviewed environment for autonomous agents that use a system identity.
- [ ] Safe sharing enforcement is on; agents aren't shared org-wide by default.
- [ ] High-privilege connectors are limited to specific actions.
- [ ] Agents use Entra Agent IDs, and Conditional Access policies cover their connector scopes.
- [ ] For high-impact agents, an external threat-detection endpoint reviews tool calls.
- [ ] Audit logs (Purview) and Defender alerts are monitored for agent activity and jailbreak detections.

Sources: [Security and governance](https://learn.microsoft.com/microsoft-copilot-studio/security-and-governance),
[Automatic security scan](https://learn.microsoft.com/microsoft-copilot-studio/security-scan),
[Control maker-provided credentials](https://learn.microsoft.com/microsoft-copilot-studio/configure-no-maker-authentication),
[Sharing agents with maker credentials](https://learn.microsoft.com/microsoft-copilot-studio/configure-sharing-agents-embedded-maker-credentials),
[Agent identities](https://learn.microsoft.com/microsoft-copilot-studio/govern-agents-identities-overview),
[External threat detection](https://learn.microsoft.com/microsoft-copilot-studio/external-security-provider),
[User authentication](https://learn.microsoft.com/microsoft-copilot-studio/configuration-end-user-authentication).
