"""Outbox and relay tests against PostgreSQL.

Skipped unless ``TEA_TEST_DATABASE_URL`` is set (see ``conftest.py``). The audit service
is the real ASGI app over an in-memory store; the outbox lives in the test schema.
"""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest
from test_outbox import ACTOR, BASE, RESOURCE, ServiceTransport

from tamper_evident_audit import verify_chain
from tamper_evident_audit.client import AuditClient, HttpResponse, build_event
from tamper_evident_audit.outbox import (
    Outbox,
    OutboxConflict,
    Relay,
    create_outbox_table,
    enqueue,
    requeue_failed,
)
from tamper_evident_audit.service import MemoryEventStore

psycopg = pytest.importorskip("psycopg")

ROWS = "SELECT event_id::text, attempts, failed_at IS NOT NULL, last_error FROM audit_outbox"


@pytest.fixture
def outbox_db(raw_db: Any) -> Any:
    create_outbox_table(raw_db)
    return raw_db


@pytest.fixture
def store() -> MemoryEventStore:
    return MemoryEventStore()


@pytest.fixture
def transport(store: MemoryEventStore) -> ServiceTransport:
    return ServiceTransport(store)


@pytest.fixture
def relay(transport: ServiceTransport) -> Relay:
    client = AuditClient(BASE, max_attempts=1, transport=transport, sleep=lambda _: None)
    return Relay(client, batch_size=10, jitter=lambda: 1.0)


def record(conn: Any, n: int = 1) -> list[str]:
    outbox = Outbox(source="files-api")
    with conn.transaction():
        return [
            outbox.record(conn, "document.delete", actor=ACTOR, resource=RESOURCE).event_id
            for _ in range(n)
        ]


def rows(conn: Any) -> list[tuple[Any, ...]]:
    return conn.execute(ROWS + " ORDER BY id").fetchall()


def test_create_is_idempotent(outbox_db: Any) -> None:
    create_outbox_table(outbox_db)
    assert rows(outbox_db) == []


def test_record_joins_the_callers_transaction(outbox_db: Any) -> None:
    outbox = Outbox(source="files-api")
    with pytest.raises(RuntimeError), outbox_db.transaction():
        outbox.record(outbox_db, "document.delete", actor=ACTOR, resource=RESOURCE)
        raise RuntimeError("business change failed")
    assert rows(outbox_db) == []
    [event_id] = record(outbox_db)
    assert rows(outbox_db) == [(event_id, 0, False, None)]


def test_enqueue_is_idempotent_and_detects_conflicts(outbox_db: Any) -> None:
    event = build_event("a.b", source="svc", actor=ACTOR, resource=RESOURCE)
    enqueue(outbox_db, event)
    enqueue(outbox_db, event)
    assert len(rows(outbox_db)) == 1
    other = build_event(
        "a.c", source="svc", actor=ACTOR, resource=RESOURCE, event_id=event.event_id
    )
    with pytest.raises(OutboxConflict):
        enqueue(outbox_db, other)


def test_relay_delivers_in_order_and_deletes(
    outbox_db: Any, relay: Relay, store: MemoryEventStore
) -> None:
    ids = record(outbox_db, 3)
    stats = relay.run_once(outbox_db)
    assert (stats.selected, stats.delivered, stats.retried, stats.failed) == (3, 3, 0, 0)
    assert rows(outbox_db) == []
    pairs = [(json.loads(text), link) for text, link in store.entries]
    assert [event["event_id"] for event, _ in pairs] == ids
    verify_chain(pairs)


def test_batch_size_limits_a_pass(outbox_db: Any, relay: Relay) -> None:
    record(outbox_db, 12)
    assert relay.run_once(outbox_db).delivered == 10
    assert relay.run_once(outbox_db).delivered == 2
    assert relay.run_once(outbox_db).selected == 0


def test_transient_failure_reschedules_and_stops_the_pass(
    outbox_db: Any, relay: Relay, transport: ServiceTransport, store: MemoryEventStore
) -> None:
    first, second = record(outbox_db, 2)
    transport.script.append(HttpResponse(503))
    stats = relay.run_once(outbox_db)
    assert (stats.selected, stats.delivered, stats.retried) == (2, 0, 1)
    assert stats.stalled
    assert [r[:3] for r in rows(outbox_db)] == [(first, 1, False), (second, 0, False)]
    (delay,) = outbox_db.execute(
        "SELECT extract(epoch FROM next_attempt_at - now()) FROM audit_outbox WHERE attempts = 1"
    ).fetchone()
    assert 0.5 < float(delay) <= 1.0
    # the first row is not due yet, the second one is
    assert relay.run_once(outbox_db).delivered == 1
    outbox_db.execute("UPDATE audit_outbox SET next_attempt_at = now()")
    assert relay.run_once(outbox_db).delivered == 1
    assert len(store.entries) == 2


def test_refused_event_is_parked_then_requeued(
    outbox_db: Any, relay: Relay, transport: ServiceTransport
) -> None:
    [event_id] = record(outbox_db)
    transport.script.append(HttpResponse(409, b'{"title": "Conflict"}'))
    stats = relay.run_once(outbox_db)
    assert stats.failed == 1 and not stats.stalled
    [(row_event_id, attempts, parked, error)] = rows(outbox_db)
    assert (row_event_id, attempts, parked) == (event_id, 1, True)
    assert "409" in error
    assert relay.run_once(outbox_db).selected == 0  # parked rows are skipped
    assert requeue_failed(outbox_db) == 1
    assert relay.run_once(outbox_db).delivered == 1
    assert rows(outbox_db) == []


def test_crash_before_commit_redelivers_without_duplicating(
    outbox_db: Any, relay: Relay, store: MemoryEventStore
) -> None:
    record(outbox_db)
    with pytest.raises(RuntimeError), outbox_db.transaction():
        # a pass that reaches the service but dies before its deletion commits
        relay.run_once(outbox_db)
        raise RuntimeError("relay crashed")
    assert len(rows(outbox_db)) == 1
    assert relay.run_once(outbox_db).delivered == 1
    assert len(store.entries) == 1
    assert rows(outbox_db) == []


def test_concurrent_relays_skip_locked_rows(outbox_db: Any, connect: Any, relay: Relay) -> None:
    record(outbox_db, 2)
    other = connect()
    with other.transaction():
        other.execute("SELECT id FROM audit_outbox ORDER BY id LIMIT 1 FOR UPDATE")
        stats = relay.run_once(outbox_db)
        assert (stats.selected, stats.delivered) == (1, 1)
    assert len(rows(outbox_db)) == 1


def test_run_until_stopped(outbox_db: Any, connect: Any, relay: Relay) -> None:
    record(outbox_db, 3)
    stop = threading.Event()
    opened: list[Any] = []

    def connect_and_count() -> Any:
        conn = connect()
        opened.append(conn)
        return conn

    worker = threading.Thread(
        target=relay.run, args=(connect_and_count,), kwargs={"poll_interval": 0.01, "stop": stop}
    )
    worker.start()
    try:
        for _ in range(500):
            if not rows(outbox_db):
                break
            threading.Event().wait(0.01)
    finally:
        stop.set()
        worker.join(5)
    assert not worker.is_alive()
    assert rows(outbox_db) == []
    assert len(opened) == 1 and opened[0].closed
