"""The audit service: an HTTP API that appends validated events to the log and reads them.

Install the ``service`` extra and run it with::

    python -m tamper_evident_audit.service --database-url postgresql://...

or build the ASGI app yourself with :func:`create_app` and any :class:`EventStore`.
"""

from __future__ import annotations

from .app import create_app
from .auth import (
    SCOPE_READ,
    SCOPE_WRITE,
    Authenticator,
    AuthError,
    JWTAuthenticator,
    Principal,
    RemoteJWKS,
    StaticJWKS,
)
from .intake import MAX_BODY_BYTES, IntakeError, parse_event
from .query import DEFAULT_LIMIT, MAX_LIMIT, EventFilter, EventQuery, Order, parse_query
from .store import (
    AppendResult,
    EventPage,
    EventStore,
    IdempotencyConflict,
    MemoryEventStore,
    StoredEvent,
)

__all__ = [
    "DEFAULT_LIMIT",
    "MAX_BODY_BYTES",
    "MAX_LIMIT",
    "SCOPE_READ",
    "SCOPE_WRITE",
    "AppendResult",
    "AuthError",
    "Authenticator",
    "EventFilter",
    "EventPage",
    "EventQuery",
    "EventStore",
    "IdempotencyConflict",
    "IntakeError",
    "JWTAuthenticator",
    "MemoryEventStore",
    "Order",
    "Principal",
    "RemoteJWKS",
    "StaticJWKS",
    "StoredEvent",
    "create_app",
    "parse_event",
    "parse_query",
]
