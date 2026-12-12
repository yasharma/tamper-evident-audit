"""The audit service: an HTTP intake that appends validated events to the log.

Install the ``service`` extra and run it with::

    python -m tamper_evident_audit.service --database-url postgresql://...

or build the ASGI app yourself with :func:`create_app` and any :class:`EventStore`.
"""

from __future__ import annotations

from .app import create_app
from .intake import MAX_BODY_BYTES, IntakeError, parse_event
from .store import AppendResult, EventStore, IdempotencyConflict, MemoryEventStore

__all__ = [
    "MAX_BODY_BYTES",
    "AppendResult",
    "EventStore",
    "IdempotencyConflict",
    "IntakeError",
    "MemoryEventStore",
    "create_app",
    "parse_event",
]
