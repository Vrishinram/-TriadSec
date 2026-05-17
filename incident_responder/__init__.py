"""
Incident Responder ADK Agent Package.

Exports the root_agent (IncidentCommander) for discovery by `adk web` / `adk chat`.
"""

from .agent import root_agent

__all__ = ["root_agent"]
