"""Archive export from a real ``audit_events`` table (needs ``TEA_TEST_DATABASE_URL``)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tamper_evident_audit import AuditEvent, canonicalize
from tamper_evident_audit.archive import verify_archive
from tamper_evident_audit.archive.__main__ import last_sequence_recorded_before, main

pytest.importorskip("psycopg")


def insert(db: Any, n: int) -> None:
    event = AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": "2024-01-31T14:00:00Z",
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


def test_last_sequence_recorded_before(db: Any) -> None:
    assert last_sequence_recorded_before(db, datetime.now(UTC)) == 0
    for n in range(1, 4):
        insert(db, n)
    (cutoff,) = db.execute("SELECT recorded_at FROM audit_events WHERE sequence = 3").fetchone()
    for n in range(4, 6):
        insert(db, n)
    assert last_sequence_recorded_before(db, cutoff) == 2
    assert last_sequence_recorded_before(db, cutoff - timedelta(days=1)) == 0
    assert last_sequence_recorded_before(db, datetime.now(UTC) + timedelta(days=1)) == 5


def test_cli_export_from_database(db: Any, pg_url: str, pg_schema: str, tmp_path: Path) -> None:
    for n in range(1, 8):
        insert(db, n)
    from psycopg.conninfo import make_conninfo

    url = make_conninfo(pg_url, options=f"-c search_path={pg_schema}")
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    args = ["export", "--database-url", url, "--out", str(tmp_path), "--segment-size", "3"]
    assert main([*args, "--upto", "4"]) == 0
    assert main([*args, "--recorded-before", future]) == 0
    report = verify_archive(tmp_path)
    assert report.ok, report.error
    assert (report.segments, report.entries) == (3, 7)
