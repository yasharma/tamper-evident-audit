"""The ``audit_outbox`` table in the sender's own PostgreSQL database, and writing to it.

An event is written to the outbox with the same connection, and so in the same
transaction, as the business change it describes. Either both commit or neither does,
so a committed change always has its audit event waiting for the relay.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import TYPE_CHECKING, Any

from ..canonical import canonicalize_str
from ..client import build_event
from ..masking import DEFAULT_MASKER, Masker
from ..schema import Actor, AuditEvent, Context, Outcome, Resource

if TYPE_CHECKING:
    from psycopg import Connection

__all__ = [
    "OUTBOX_DDL",
    "OUTBOX_TABLE",
    "Outbox",
    "OutboxConflict",
    "create_outbox_table",
    "enqueue",
]

#: Name of the outbox table.
OUTBOX_TABLE = "audit_outbox"

#: Idempotent DDL creating the outbox table and its index of due rows.
OUTBOX_DDL = """
CREATE TABLE IF NOT EXISTS audit_outbox (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id        uuid        NOT NULL UNIQUE,
    canonical_event text        NOT NULL,
    enqueued_at     timestamptz NOT NULL DEFAULT now(),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    failed_at       timestamptz
);
CREATE INDEX IF NOT EXISTS audit_outbox_due
    ON audit_outbox (next_attempt_at, id) WHERE failed_at IS NULL;
"""

_INSERT = (
    b"INSERT INTO audit_outbox (event_id, canonical_event) VALUES (%s::uuid, %s) "
    b"ON CONFLICT (event_id) DO NOTHING RETURNING id"
)
_EXISTING = b"SELECT canonical_event FROM audit_outbox WHERE event_id = %s::uuid"


class OutboxConflict(Exception):
    """The outbox already holds a different event under this ``event_id``."""

    def __init__(self, event_id: str) -> None:
        self.event_id = event_id
        super().__init__(f"outbox already holds a different event {event_id}")


def create_outbox_table(conn: Connection[Any]) -> None:
    """Create ``audit_outbox`` if it does not exist (safe to run repeatedly)."""
    with conn.transaction():
        conn.execute(OUTBOX_DDL.encode())


def enqueue(conn: Connection[Any], event: AuditEvent) -> None:
    """Add ``event`` to the outbox using ``conn``'s current transaction.

    Nothing is committed here: the row becomes visible to the relay only when the
    caller commits. Enqueuing the identical event twice is a no-op; a different event
    under a used ``event_id`` raises :class:`OutboxConflict`.
    """
    text = canonicalize_str(event.to_dict())
    if conn.execute(_INSERT, (event.event_id, text)).fetchone() is not None:
        return
    row = conn.execute(_EXISTING, (event.event_id,)).fetchone()
    if row is not None and row[0] != text:
        raise OutboxConflict(event.event_id)


class Outbox:
    """Records events into the outbox with a default ``context.source``.

    ``record`` takes the same arguments as
    :meth:`~tamper_evident_audit.client.AuditClient.emit`, plus the connection whose
    transaction the event should join. ``details`` are masked by ``masker`` before the
    event is stored (``None`` turns masking off)::

        outbox = Outbox(source="files-api")
        with conn.transaction():
            conn.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
            outbox.record(conn, "document.delete", actor=..., resource=...)
    """

    def __init__(
        self, *, source: str | None = None, masker: Masker | None = DEFAULT_MASKER
    ) -> None:
        if source is not None:
            Context(source=source)  # validate early
        self.source = source
        self.masker = masker

    def record(
        self,
        conn: Connection[Any],
        action: str,
        *,
        actor: Actor | Mapping[str, Any],
        resource: Resource | Mapping[str, Any],
        outcome: Outcome | str = Outcome.SUCCESS,
        context: Context | Mapping[str, Any] | None = None,
        details: Mapping[str, Any] | None = None,
        event_id: str | uuid.UUID | None = None,
        occurred_at: datetime | None = None,
    ) -> AuditEvent:
        """Validate an event and enqueue it in ``conn``'s transaction; returns the event.

        Raises :class:`~tamper_evident_audit.errors.ValidationError` before touching
        the database if the arguments do not form a valid event.
        """
        event = build_event(
            action,
            source=self.source,
            actor=actor,
            resource=resource,
            outcome=outcome,
            context=context,
            details=details,
            event_id=event_id,
            occurred_at=occurred_at,
            masker=self.masker,
        )
        enqueue(conn, event)
        return event
