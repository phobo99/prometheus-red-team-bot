"""Target adapters (Local, REST, request template, OpenAI-compatible chat, Slack)."""

from .base import Message, TargetAdapter, TargetResponse

__all__ = ["Message", "TargetAdapter", "TargetResponse"]
