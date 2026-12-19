"""Verifier against a real ``audit_events`` table (needs ``TEA_TEST_DATABASE_URL``)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest

from tamper_evident_audit import AuditEvent, canonicalize
from tamper_evident_audit.verify import verify_source
from tamper_evident_audit.verify.__main__ import main
from tamper_evident_audit.verify.sources import PostgresSource
from tamper_evident_audit.verify.state import load_state

pytest.importorskip("psycopg")


def insert(db: Any, n: int) -> None:
    event = AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": "2024-01-31T14:00:00.123456+02:00",
            "actor": {"type": "service", "id": f"svc-{n}"},
            "action": "job.run",
            "resource": {"type": "job", "id": f"job-{n}"},
            "outcome": "success",
            "context": {"source": "scheduler"},
        }
    )
    db.execute(
        "INSERT INTO audit_events (canonical_event) VALUES (%s)",
        (canonicalize(event.to_dict()).decode(),),
    )


def bypass_triggers(db: Any, statement: str) -> None:
    """Simulate an owner who disables the append-only triggers."""
    db.execute("ALTER TABLE audit_events DISABLE TRIGGER USER")
    try:
        db.execute(statement.encode())
    finally:
        db.execute("ALTER TABLE audit_events ENABLE TRIGGER USER")


def test_verifies_database_log_in_batches(db: Any) -> None:
    for n in range(1, 8):
        insert(db, n)
    report = verify_source(PostgresSource(db, batch_size=3))
    assert report.ok and report.checked == 7 and report.head is not None
    assert report.head.sequence == 7


def test_empty_database_log(db: Any) -> None:
    assert verify_source(PostgresSource(db)).ok


def test_detects_edited_query_column(db: Any) -> None:
    for n in range(1, 4):
        insert(db, n)
    bypass_triggers(db, "UPDATE audit_events SET actor_id = 'someone' WHERE sequence = 2")
    report = verify_source(PostgresSource(db))
    assert report.error is not None and report.error.sequence == 2
    assert "column actor_id" in report.error.message


def test_detects_deleted_row(db: Any) -> None:
    for n in range(1, 4):
        insert(db, n)
    bypass_triggers(db, "DELETE FROM audit_events WHERE sequence = 2")
    report = verify_source(PostgresSource(db))
    assert report.error is not None and report.error.sequence == 3


def test_cli_incremental_against_database(
    db: Any, pg_url: str, pg_schema: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from psycopg.conninfo import make_conninfo

    url = make_conninfo(pg_url, options=f"-c search_path={pg_schema}")
    state = tmp_path / "state.json"
    for n in range(1, 4):
        insert(db, n)
    assert main(["--database-url", url, "--state", str(state)]) == 0
    insert(db, 4)
    assert main(["--database-url", url, "--state", str(state), "--json"]) == 0
    assert '"checked": 1' in capsys.readouterr().out.splitlines()[-1]
    saved = load_state(state)
    assert saved is not None and saved.sequence == 4

    bypass_triggers(db, "DELETE FROM audit_events WHERE sequence = 4")
    assert main(["--database-url", url, "--state", str(state)]) == 1
    assert "verified before" in capsys.readouterr().out
