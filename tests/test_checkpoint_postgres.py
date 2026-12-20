"""Checkpoint CLI against a real ``audit_events`` table (needs ``TEA_TEST_DATABASE_URL``)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("psycopg")
pytest.importorskip("cryptography")

from tamper_evident_audit import AuditEvent, canonicalize  # noqa: E402
from tamper_evident_audit.checkpoint import SignedCheckpoint  # noqa: E402
from tamper_evident_audit.checkpoint.__main__ import main  # noqa: E402


def insert(db: Any, n: int) -> None:
    event = AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": "2024-01-31T12:00:00Z",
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


def test_create_and_verify_against_database(
    db: Any, pg_url: str, pg_schema: str, tmp_path: Path
) -> None:
    from psycopg.conninfo import make_conninfo

    url = make_conninfo(pg_url, options=f"-c search_path={pg_schema}")
    priv, pub, out = tmp_path / "k.pem", tmp_path / "k.pub", tmp_path / "cp.json"
    assert main(["keygen", "--private-key", str(priv), "--public-key", str(pub)]) == 0
    for n in range(1, 4):
        insert(db, n)
    create = ["create", "--key", str(priv), "--log-id", "l", "--database-url", url]
    assert main([*create, "--output", str(out)]) == 0
    assert SignedCheckpoint.from_json(out.read_text()).checkpoint.sequence == 3

    insert(db, 4)  # later appends do not affect an earlier checkpoint
    verify = ["verify", str(out), "--public-key", str(pub), "--database-url", url]
    assert main(verify) == 0

    db.execute("ALTER TABLE audit_events DISABLE TRIGGER USER")
    try:
        db.execute("UPDATE audit_events SET entry_hash = repeat('0', 64) WHERE sequence = 3")
    finally:
        db.execute("ALTER TABLE audit_events ENABLE TRIGGER USER")
    assert main(verify) == 1
