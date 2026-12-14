"""Transactional outbox and relay: at-least-once delivery that survives crashes and outages.

A sender writes each audit event into an ``audit_outbox`` table in its *own* PostgreSQL
database, in the same transaction as the business change. A relay process then sends
pending rows to the audit service and deletes them once the service has stored them::

    from tamper_evident_audit.outbox import Outbox, Relay, create_outbox_table

    create_outbox_table(conn)  # once
    outbox = Outbox(source="files-api")
    with conn.transaction():
        ...  # the business change
        outbox.record(conn, "document.delete", actor=..., resource=...)

    Relay(AuditClient(url, max_attempts=2)).run(lambda: psycopg.connect(dsn, autocommit=True))

Needs :mod:`psycopg` (the ``postgres`` extra). See ``docs/outbox.md``.
"""

from .relay import Delivery, Relay, RelayStats, deliver, requeue_failed
from .table import (
    OUTBOX_DDL,
    OUTBOX_TABLE,
    Outbox,
    OutboxConflict,
    create_outbox_table,
    enqueue,
)

__all__ = [
    "OUTBOX_DDL",
    "OUTBOX_TABLE",
    "Delivery",
    "Outbox",
    "OutboxConflict",
    "Relay",
    "RelayStats",
    "create_outbox_table",
    "deliver",
    "enqueue",
    "requeue_failed",
]
