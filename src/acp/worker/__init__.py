"""ACP worker.

Runs tasks queued with ``POST /tasks/{id}/execute?mode=async``, reclaims tasks
whose worker died mid-run, relays the transactional outbox to the event bus,
publishes signed audit checkpoints to the configured external sinks and applies
retention. Run: ``python -m acp.worker`` or ``acp-worker``.
"""

from acp.worker.__main__ import main

__all__ = ["main"]
