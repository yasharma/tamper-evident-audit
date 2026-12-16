"""The relay: moves events from ``audit_outbox`` to the audit service.

Each pass (:meth:`Relay.run_once`) runs in one transaction:

1. lock up to ``batch_size`` due rows, oldest first, with ``FOR UPDATE SKIP LOCKED``
   (so several relays can share one outbox without sending a row twice at once);
2. send each with :meth:`AuditClient.send <tamper_evident_audit.client.AuditClient.send>`;
3. delete delivered rows; reschedule rows that hit a transient failure with capped
   exponential backoff; park rows the service refused (``failed_at`` is set) for an
   operator to inspect, fix or :func:`requeue_failed`. A ``401`` / ``403`` counts as
   transient: it is the relay's credentials that need fixing, not the event.

A transient failure means the service is unreachable or overloaded, so the rest of the
batch is left for the next pass instead of being tried now.

Delivery is at least once: if the relay dies after the service stored an event but
before the row's deletion commits, the event is sent again on the next pass. The service
deduplicates by ``event_id`` and answers with the original chain link, so the log still
holds each event exactly once.
"""

from __future__ import annotations

import json
import logging
import random
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from ..client import (
    AuditClient,
    DeliveryFailed,
    EventRejected,
    InvalidReceipt,
    Receipt,
    Unauthorized,
)
from ..schema import AuditEvent

if TYPE_CHECKING:
    from psycopg import Connection

__all__ = ["Delivery", "Relay", "RelayStats", "deliver", "requeue_failed"]

log = logging.getLogger(__name__)

#: Longest ``last_error`` text kept in a row.
MAX_ERROR_LENGTH = 2000

_SELECT_DUE = (
    b"SELECT id, canonical_event, attempts FROM audit_outbox "
    b"WHERE failed_at IS NULL AND next_attempt_at <= now() "
    b"ORDER BY id LIMIT %s FOR UPDATE SKIP LOCKED"
)
_DELETE = b"DELETE FROM audit_outbox WHERE id = %s"
_RESCHEDULE = (
    b"UPDATE audit_outbox SET attempts = attempts + 1, "
    b"next_attempt_at = now() + make_interval(secs => %s), last_error = %s WHERE id = %s"
)
_PARK = (
    b"UPDATE audit_outbox SET attempts = attempts + 1, failed_at = now(), last_error = %s "
    b"WHERE id = %s"
)
_REQUEUE = (
    b"UPDATE audit_outbox SET failed_at = NULL, next_attempt_at = now() WHERE failed_at IS NOT NULL"
)


@dataclass(frozen=True, slots=True)
class Delivery:
    """What happened to one outbox row.

    ``status`` is ``"delivered"`` (with the service's ``receipt``), ``"retry"`` (a
    transient failure; try again later) or ``"failed"`` (needs a human).
    """

    status: Literal["delivered", "retry", "failed"]
    error: str = ""
    receipt: Receipt | None = None


def deliver(client: AuditClient, canonical_event: str) -> Delivery:
    """Send one stored event and classify the outcome. Never raises :class:`EmitError`."""
    try:
        event = AuditEvent.from_dict(json.loads(canonical_event))
    except (ValueError, TypeError) as exc:  # includes ValidationError and bad JSON
        return Delivery("failed", f"unreadable outbox row: {exc}")
    try:
        receipt = client.send(event)
    except DeliveryFailed as exc:
        return Delivery("retry", str(exc))
    except Unauthorized as exc:  # the relay's credentials, not the event, are the problem
        return Delivery("retry", f"{type(exc).__name__}: {exc}")
    except (EventRejected, InvalidReceipt) as exc:
        return Delivery("failed", f"{type(exc).__name__}: {exc}")
    return Delivery("delivered", receipt=receipt)


@dataclass(frozen=True, slots=True)
class RelayStats:
    """Counts from one :meth:`Relay.run_once` pass."""

    selected: int = 0
    delivered: int = 0
    retried: int = 0
    failed: int = 0

    @property
    def stalled(self) -> bool:
        """``True`` if the pass stopped early on a transient failure."""
        return self.retried > 0


def requeue_failed(conn: Connection[Any]) -> int:
    """Make every parked row due again; returns how many were requeued."""
    with conn.transaction():
        return conn.execute(_REQUEUE).rowcount


class Relay:
    """Delivers outbox rows through ``client``.

    The client's own retries happen while the row is locked, so give it a small
    ``max_attempts`` (e.g. 2) and let the relay's backoff handle longer outages: a row
    whose delivery failed for the *n*-th time waits a random time between half and all of
    ``min(max_retry_backoff, retry_backoff * 2 ** (n - 1))`` seconds.
    """

    def __init__(
        self,
        client: AuditClient,
        *,
        batch_size: int = 100,
        retry_backoff: float = 1.0,
        max_retry_backoff: float = 300.0,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        if retry_backoff < 0 or max_retry_backoff < 0:
            raise ValueError("backoffs must be non-negative")
        self.client = client
        self.batch_size = batch_size
        self.retry_backoff = retry_backoff
        self.max_retry_backoff = max_retry_backoff
        self._jitter = jitter

    def retry_delay(self, attempts: int) -> float:
        """Seconds to wait after the ``attempts``-th failed delivery of a row."""
        ceiling = min(self.max_retry_backoff, self.retry_backoff * 2 ** max(attempts - 1, 0))
        return ceiling * (0.5 + self._jitter() / 2)

    def run_once(self, conn: Connection[Any]) -> RelayStats:
        """Process one batch of due rows in one transaction on ``conn``.

        ``conn`` should be the relay's own connection (autocommit mode is fine; the
        pass opens and commits its own transaction).
        """
        delivered = retried = failed = 0
        with conn.transaction():
            rows = conn.execute(_SELECT_DUE, (self.batch_size,)).fetchall()
            for row_id, canonical_event, attempts in rows:
                outcome = deliver(self.client, canonical_event)
                error = outcome.error[:MAX_ERROR_LENGTH]
                if outcome.status == "delivered":
                    conn.execute(_DELETE, (row_id,))
                    delivered += 1
                elif outcome.status == "failed":
                    log.error("outbox row %s parked: %s", row_id, error)
                    conn.execute(_PARK, (error, row_id))
                    failed += 1
                else:
                    delay = self.retry_delay(attempts + 1)
                    log.warning("outbox row %s retry in %.1fs: %s", row_id, delay, error)
                    conn.execute(_RESCHEDULE, (delay, error, row_id))
                    retried += 1
                    break  # the service is struggling; leave the rest for later
        return RelayStats(len(rows), delivered, retried, failed)

    def run(
        self,
        connect: Callable[[], Connection[Any]],
        *,
        poll_interval: float = 1.0,
        stop: threading.Event | None = None,
    ) -> None:
        """Relay until ``stop`` is set, reconnecting after database errors.

        ``connect`` opens a new connection. After a full batch the next pass starts at
        once; otherwise the relay waits ``poll_interval`` seconds.
        """
        import psycopg

        stop = stop or threading.Event()
        conn: Connection[Any] | None = None
        try:
            while not stop.is_set():
                try:
                    if conn is None or conn.closed:
                        conn = connect()
                    stats = self.run_once(conn)
                except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
                    log.warning("outbox database error, reconnecting: %s", exc)
                    if conn is not None:
                        conn.close()
                    conn = None
                    stop.wait(poll_interval)
                    continue
                if stats.selected < self.batch_size or stats.stalled:
                    stop.wait(poll_interval)
        finally:
            if conn is not None:
                conn.close()
