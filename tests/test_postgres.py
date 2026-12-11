"""PostgreSQL storage tests: migrations, chain triggers and append-only enforcement.

Skipped unless ``TEA_TEST_DATABASE_URL`` is set (see ``conftest.py``).
"""

from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest

from tamper_evident_audit import (
    AuditEvent,
    ChainLink,
    HashChain,
    MigrationError,
    canonicalize,
    verify_chain,
)
from tamper_evident_audit.migrate import (
    MIGRATIONS_TABLE,
    Migration,
    apply_migrations,
    load_migrations,
    migration_status,
)

psycopg = pytest.importorskip("psycopg")
errors = psycopg.errors

VECTORS_PATH = Path(__file__).resolve().parent.parent / "test-vectors" / "hash-chain-v1.json"
VECTORS: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

INSERT = (
    b"INSERT INTO audit_events (canonical_event) VALUES (%s) "
    b"RETURNING sequence, prev_hash, event_digest, entry_hash"
)
LINK_COLUMNS = "sequence, prev_hash, event_digest, entry_hash"


def make_event(**overrides: Any) -> AuditEvent:
    data: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": "2024-05-01T08:30:00Z",
        "actor": {"type": "service", "id": "svc-reports"},
        "action": "report.export",
        "resource": {"type": "report", "id": "r-7"},
        "outcome": "success",
        "context": {"source": "reports-api", "tenant_id": "t-1"},
        "details": {"format": "csv", "rows": 120},
    }
    data.update(overrides)
    return AuditEvent.from_dict(data)


def canonical(event: AuditEvent) -> str:
    return canonicalize(event.to_dict()).decode("utf-8")


def insert(conn: Any, event: AuditEvent) -> ChainLink:
    row = conn.execute(INSERT, (canonical(event),)).fetchone()
    return ChainLink(*row)


def read_chain(conn: Any) -> list[tuple[dict[str, Any], ChainLink]]:
    rows = conn.execute(
        f"SELECT canonical_event, {LINK_COLUMNS} FROM audit_events ORDER BY sequence".encode()
    ).fetchall()
    return [(json.loads(row[0]), ChainLink(*row[1:])) for row in rows]


def count(conn: Any) -> int:
    return conn.execute(b"SELECT count(*) FROM audit_events").fetchone()[0]


# --- migrations -------------------------------------------------------------------


def test_migrations_apply_once(raw_db: Any) -> None:
    known = load_migrations()
    assert [m for m, applied in migration_status(raw_db) if applied] == []
    assert apply_migrations(raw_db) == known
    assert apply_migrations(raw_db) == []
    assert all(applied for _, applied in migration_status(raw_db))


def test_edited_migration_is_detected(db: Any) -> None:
    db.execute(f"UPDATE {MIGRATIONS_TABLE} SET checksum = repeat('0', 64)".encode())
    with pytest.raises(MigrationError, match="changed after it was applied"):
        apply_migrations(db)
    with pytest.raises(MigrationError):
        migration_status(db)


def test_failed_migration_leaves_nothing_behind(raw_db: Any) -> None:
    broken = [*load_migrations(), Migration(2, "broken", "SELEC nope;")]
    with pytest.raises(errors.SyntaxError):
        apply_migrations(raw_db, broken)
    exists = raw_db.execute(b"SELECT to_regclass('audit_events') IS NOT NULL").fetchone()[0]
    assert exists is False


# --- chain computed by the database -----------------------------------------------


def test_database_links_match_published_vectors(db: Any) -> None:
    for entry in VECTORS["entries"]:
        row = db.execute(INSERT, (entry["canonical_event"],)).fetchone()
        assert ChainLink(*row) == ChainLink(**entry["link"])


def test_database_links_match_python_chain(db: Any) -> None:
    chain = HashChain()
    events = [make_event(), make_event(details={"note": "naïve ✓  "}), make_event()]
    for event in events:
        assert insert(db, event) == chain.append(event)
    verify_chain(read_chain(db))


def test_query_columns_are_filled_from_the_event(db: Any) -> None:
    event = make_event(occurred_at="2024-05-01T12:30:00+04:00")
    insert(db, event)
    row = db.execute(
        b"SELECT event_id, occurred_at, actor_type, actor_id, action, resource_type, "
        b"resource_id, outcome, source, tenant_id, event, recorded_at FROM audit_events"
    ).fetchone()
    assert str(row[0]) == event.event_id
    assert row[1] == event.occurred_at
    assert row[2:10] == (
        "service",
        "svc-reports",
        "report.export",
        "report",
        "r-7",
        "success",
        "reports-api",
        "t-1",
    )
    assert row[10] == event.to_dict()
    assert row[11] is not None


def test_supplied_link_values_are_cross_checked(db: Any) -> None:
    event = make_event()
    expected = HashChain().append(event)
    row = db.execute(
        f"INSERT INTO audit_events (canonical_event, {LINK_COLUMNS}) "
        f"VALUES (%s, %s, %s, %s, %s) RETURNING {LINK_COLUMNS}".encode(),
        (canonical(event), *expected.to_dict().values()),
    ).fetchone()
    assert ChainLink(*row) == expected


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("sequence", 2),
        ("prev_hash", "1" * 64),
        ("event_digest", "2" * 64),
        ("entry_hash", "3" * 64),
    ],
)
def test_wrong_supplied_link_value_is_rejected(db: Any, column: str, value: Any) -> None:
    with pytest.raises(errors.CheckViolation, match=column):
        db.execute(
            f"INSERT INTO audit_events (canonical_event, {column}) VALUES (%s, %s)".encode(),
            (canonical(make_event()), value),
        )
    assert count(db) == 0


def test_non_object_event_is_rejected(db: Any) -> None:
    with pytest.raises(errors.CheckViolation):
        db.execute(INSERT, ("[1, 2]",))


def test_incomplete_event_is_rejected(db: Any) -> None:
    with pytest.raises(errors.NotNullViolation):
        db.execute(INSERT, ('{"event_id":"00000000-0000-4000-8000-000000000009"}',))


def test_multi_row_insert_chains_each_row(db: Any) -> None:
    events = [make_event() for _ in range(3)]
    db.execute(
        b"INSERT INTO audit_events (canonical_event) VALUES (%s), (%s), (%s)",
        [canonical(e) for e in events],
    )
    chain = HashChain()
    assert [link for _, link in read_chain(db)] == [chain.append(e) for e in events]


def test_duplicate_event_id_keeps_chain_intact(db: Any) -> None:
    first = make_event()
    insert(db, first)
    with pytest.raises(errors.UniqueViolation):
        insert(db, first)
    skipped = db.execute(
        b"INSERT INTO audit_events (canonical_event) VALUES (%s) "
        b"ON CONFLICT (event_id) DO NOTHING RETURNING sequence",
        (canonical(first),),
    ).fetchone()
    assert skipped is None
    assert insert(db, make_event()).sequence == 2
    verify_chain(read_chain(db))


def test_concurrent_writers_produce_one_unbroken_chain(db: Any, connect: Any) -> None:
    writers, per_writer = 4, 10
    conns = [connect() for _ in range(writers)]
    failures: list[BaseException] = []

    def write(conn: Any) -> None:
        try:
            for _ in range(per_writer):
                insert(conn, make_event())
        except BaseException as exc:  # surfaced by the assertion below
            failures.append(exc)

    threads = [threading.Thread(target=write, args=(c,)) for c in conns]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert failures == []
    last = verify_chain(read_chain(db))
    assert last is not None and last.sequence == writers * per_writer


# --- append-only ------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        b"UPDATE audit_events SET action = 'report.delete'",
        b"UPDATE audit_events SET recorded_at = now()",
        b"DELETE FROM audit_events",
        b"TRUNCATE audit_events",
    ],
)
def test_changes_to_stored_events_are_rejected(db: Any, statement: bytes) -> None:
    insert(db, make_event())
    with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
        db.execute(statement)
    assert count(db) == 1
    verify_chain(read_chain(db))
