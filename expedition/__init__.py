"""The Claude Expedition: shared lab harness.

Every camp builds an agent on top of :mod:`expedition.harness`. The harness
owns the agent loop, so security controls (policies, guards, audit) live
*outside* the model. That is the core lesson of the expedition: assume the
model can be steered, and make the harness enforce the rules.
"""

from .harness import (
    Agent,
    AuditLog,
    ClaudeModel,
    Decision,
    ScriptedModel,
    Step,
    Tool,
    ToolCall,
)

__all__ = [
    "Agent",
    "AuditLog",
    "ClaudeModel",
    "Decision",
    "ScriptedModel",
    "Step",
    "Tool",
    "ToolCall",
]
