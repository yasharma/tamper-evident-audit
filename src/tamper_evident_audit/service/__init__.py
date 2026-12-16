"""The audit service: an HTTP intake that appends validated events to the log.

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
from .store import AppendResult, EventStore, IdempotencyConflict, MemoryEventStore

__all__ = [
    "MAX_BODY_BYTES",
    "SCOPE_READ",
    "SCOPE_WRITE",
    "AppendResult",
    "AuthError",
    "Authenticator",
    "EventStore",
    "IdempotencyConflict",
    "IntakeError",
    "JWTAuthenticator",
    "MemoryEventStore",
    "Principal",
    "RemoteJWKS",
    "StaticJWKS",
    "create_app",
    "parse_event",
]
