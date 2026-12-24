"""Tests for archive segments: export, verification, continuation and the CLI."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tamper_evident_audit import AuditEvent, HashChain, canonicalize
from tamper_evident_audit.archive import (
    MANIFEST_FORMAT,
    ArchiveError,
    archive_head,
    export_segment,
    list_manifests,
    read_manifest,
    verify_archive,
    verify_segment,
)
from tamper_evident_audit.archive.__main__ import main, plan_segments
from tamper_evident_audit.errors import ChainError
from tamper_evident_audit.verify import StoredEntry


def make_event(n: int) -> AuditEvent:
    return AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": f"2024-01-31T12:00:{n % 60:02d}Z",
            "actor": {"type": "user", "id": f"u-{n}"},
            "action": "document.delete",
            "resource": {"type": "document", "id": f"doc-{n}"},
            "outcome": "success",
            "context": {"source": "files-api"},
            "details": {"n": n, "note": "café ✓"},
        }
    )


class ListSource:
    """In-memory entry source behaving like the database."""

    def __init__(self, count: int) -> None:
        chain = HashChain()
        self.rows: list[StoredEntry] = []
        for n in range(1, count + 1):
            event = make_event(n)
            self.rows.append(
                StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode())
            )

    def head_sequence(self) -> int:
        return self.rows[-1].link.sequence if self.rows else 0

    def entry_at(self, sequence: int) -> StoredEntry | None:
        return next((e for e in self.rows if e.link.sequence == sequence), None)

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        yield from (e for e in self.rows if after < e.link.sequence <= upto)


@pytest.fixture
def source() -> ListSource:
    return ListSource(10)


# --- export and verify ----------------------------------------------------------------


def test_export_writes_segment_and_manifest(source: ListSource, tmp_path: Path) -> None:
    manifest = export_segment(source, tmp_path, 1, 4)
    assert manifest.anchor is None
    assert manifest.head == source.rows[3].link
    assert manifest.count == 4
    data = tmp_path / "segment-000000000001-000000000004.jsonl"
    lines = data.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    first = json.loads(lines[0])
    assert first["canonical_event"] == source.rows[0].event
    assert first["entry_hash"] == source.rows[0].link.entry_hash
    doc = json.loads((tmp_path / f"{manifest.stem}.manifest.json").read_text())
    assert doc["format"] == MANIFEST_FORMAT
    assert doc["file"] == data.name
    assert read_manifest(tmp_path / f"{manifest.stem}.manifest.json") == manifest
    verify_segment(tmp_path, manifest)
    assert not list(tmp_path.glob(".*"))  # no temporary files left behind


def test_segments_chain_together(source: ListSource, tmp_path: Path) -> None:
    one = export_segment(source, tmp_path, 1, 4)
    two = export_segment(source, tmp_path, 5, 10, expected_anchor=one.head)
    assert two.anchor == one.head
    report = verify_archive(tmp_path)
    assert report.ok, report.error
    assert (report.segments, report.entries, report.first_sequence) == (2, 10, 1)
    assert report.head == source.rows[-1].link
    assert archive_head(tmp_path) == two.head


def test_archive_may_start_after_a_trusted_anchor(source: ListSource, tmp_path: Path) -> None:
    export_segment(source, tmp_path, 6, 10)
    assert not verify_archive(tmp_path).ok
    report = verify_archive(tmp_path, anchor=source.rows[4].link)
    assert report.ok, report.error
    assert report.first_sequence == 6


def test_empty_archive_verifies(tmp_path: Path) -> None:
    report = verify_archive(tmp_path)
    assert report.ok and report.segments == 0 and report.head is None
    assert archive_head(tmp_path) is None


def test_export_accepts_parsed_events(source: ListSource, tmp_path: Path) -> None:
    parsed = ListSource(0)
    parsed.rows = [replace(e, event=json.loads(str(e.event))) for e in source.rows]
    manifest = export_segment(parsed, tmp_path, 1, 10)
    verify_segment(tmp_path, manifest)


@pytest.mark.parametrize(("first", "last"), [(0, 3), (5, 4), (1, 11)])
def test_export_rejects_bad_ranges(
    source: ListSource, tmp_path: Path, first: int, last: int
) -> None:
    with pytest.raises(ArchiveError):
        export_segment(source, tmp_path, first, last)


def test_export_refuses_to_overwrite(source: ListSource, tmp_path: Path) -> None:
    export_segment(source, tmp_path, 1, 4)
    with pytest.raises(ArchiveError, match="already exists"):
        export_segment(source, tmp_path, 1, 4)


def test_export_refuses_tampered_log(source: ListSource, tmp_path: Path) -> None:
    other = canonicalize(make_event(99).to_dict()).decode()
    source.rows[2] = replace(source.rows[2], event=other)
    with pytest.raises(ChainError) as info:
        export_segment(source, tmp_path, 1, 5)
    assert info.value.sequence == 3
    assert list(tmp_path.iterdir()) == []


def test_export_refuses_tampered_anchor(source: ListSource, tmp_path: Path) -> None:
    other = canonicalize(make_event(99).to_dict()).decode()
    source.rows[3] = replace(source.rows[3], event=other)
    with pytest.raises(ChainError) as info:
        export_segment(source, tmp_path, 5, 6)
    assert info.value.sequence == 4


def test_export_refuses_gap(source: ListSource, tmp_path: Path) -> None:
    del source.rows[6]
    with pytest.raises(ChainError):
        export_segment(source, tmp_path, 1, 9)


def test_export_refuses_rewritten_history(source: ListSource, tmp_path: Path) -> None:
    one = export_segment(source, tmp_path, 1, 4)
    rewritten = ListSource(10)
    rewritten.rows[0] = replace(
        rewritten.rows[0], event=canonicalize(make_event(99).to_dict()).decode()
    )
    chain = HashChain()  # recompute every link after the edit, as an attacker would
    for i, entry in enumerate(rewritten.rows):
        rewritten.rows[i] = replace(entry, link=chain.append(json.loads(str(entry.event))))
    with pytest.raises(ChainError, match="archive's head"):
        export_segment(rewritten, tmp_path, 5, 10, expected_anchor=one.head)


# --- detecting changes to an archive --------------------------------------------------


def _segment_file(tmp_path: Path) -> Path:
    return next(tmp_path.glob("segment-*.jsonl"))


def test_edited_segment_is_detected(source: ListSource, tmp_path: Path) -> None:
    export_segment(source, tmp_path, 1, 4)
    path = _segment_file(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").replace("u-2", "u-7"), encoding="utf-8")
    report = verify_archive(tmp_path)
    assert not report.ok and "digest" in (report.error or "")


def test_consistent_forgery_is_detected_by_the_chain(source: ListSource, tmp_path: Path) -> None:
    """Edit an event and fix the manifest digest too: the chain still catches it."""
    manifest = export_segment(source, tmp_path, 1, 4)
    path = _segment_file(tmp_path)
    data = path.read_text(encoding="utf-8").replace("u-2", "u-7").encode()
    path.write_bytes(data)
    mpath = tmp_path / f"{manifest.stem}.manifest.json"
    doc = json.loads(mpath.read_text())
    doc["sha256"], doc["size"] = hashlib.sha256(data).hexdigest(), len(data)
    mpath.write_text(json.dumps(doc))
    report = verify_archive(tmp_path)
    assert not report.ok and "link 2" in (report.error or "")


def test_missing_segment_is_detected(source: ListSource, tmp_path: Path) -> None:
    export_segment(source, tmp_path, 1, 3)
    middle = export_segment(source, tmp_path, 4, 6, expected_anchor=source.rows[2].link)
    export_segment(source, tmp_path, 7, 10, expected_anchor=middle.head)
    (tmp_path / f"{middle.stem}.manifest.json").unlink()
    (tmp_path / f"{middle.stem}.jsonl").unlink()
    report = verify_archive(tmp_path)
    assert not report.ok and "starting at sequence 4" in (report.error or "")
    assert report.segments == 1


def test_missing_data_file_is_detected(source: ListSource, tmp_path: Path) -> None:
    export_segment(source, tmp_path, 1, 4)
    _segment_file(tmp_path).unlink()
    report = verify_archive(tmp_path)
    assert not report.ok and "cannot read" in (report.error or "")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("format", "other"),
        ("count", 5),
        ("first_sequence", 2),
        ("sha256", "XYZ"),
        ("anchor", {"sequence": 0}),
        ("file", "elsewhere.jsonl"),
    ],
)
def test_malformed_manifest_is_rejected(
    source: ListSource, tmp_path: Path, field: str, value: object
) -> None:
    manifest = export_segment(source, tmp_path, 1, 4)
    path = tmp_path / f"{manifest.stem}.manifest.json"
    doc = json.loads(path.read_text())
    doc[field] = value
    path.write_text(json.dumps(doc))
    with pytest.raises(ArchiveError):
        read_manifest(path)
    assert not verify_archive(tmp_path).ok


def test_forged_head_link_is_rejected(source: ListSource, tmp_path: Path) -> None:
    manifest = export_segment(source, tmp_path, 1, 4)
    path = tmp_path / f"{manifest.stem}.manifest.json"
    doc = json.loads(path.read_text())
    doc["head"]["entry_hash"] = "0" * 64
    path.write_text(json.dumps(doc))
    with pytest.raises(ArchiveError, match="entry_hash"):
        read_manifest(path)


# --- CLI ------------------------------------------------------------------------------


def test_plan_segments() -> None:
    assert plan_segments(1, 10, 4) == [(1, 4), (5, 8), (9, 10)]
    assert plan_segments(5, 5, 4) == [(5, 5)]
    assert plan_segments(6, 5, 4) == []


def _export_file(source: ListSource, path: Path) -> None:
    with path.open("w", encoding="utf-8") as out:
        for entry in source.rows:
            row = {"event": json.loads(str(entry.event)), **entry.link.to_dict()}
            out.write(json.dumps(row) + "\n")


def test_cli_export_and_verify(
    source: ListSource, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "log.jsonl"
    _export_file(source, log)
    out = tmp_path / "archive"
    assert main(["export", "--file", str(log), "--out", str(out), "--upto", "7",
                 "--segment-size", "3"]) == 0  # fmt: skip
    assert "wrote segment-000000000007-000000000007" in capsys.readouterr().out
    assert len(list_manifests(out)) == 3

    # a second run continues from the archive's head
    assert main(["export", "--file", str(log), "--out", str(out), "--upto", "10", "--json"]) == 0
    written = json.loads(capsys.readouterr().out)
    assert [(m["first_sequence"], m["last_sequence"]) for m in written] == [(8, 10)]

    assert main(["export", "--file", str(log), "--out", str(out), "--upto", "10"]) == 0
    assert "nothing to archive" in capsys.readouterr().out

    assert main(["verify", str(out)]) == 0
    assert "OK: 4 segments, 10 entries (sequences 1-10)" in capsys.readouterr().out
    assert main(["verify", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_verify_failure_and_errors(
    source: ListSource, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export_segment(source, tmp_path, 1, 4)
    path = _segment_file(tmp_path)
    path.write_bytes(path.read_bytes() + b"\n")
    assert main(["verify", str(tmp_path)]) == 1
    assert "FAILED" in capsys.readouterr().out
    assert main(["verify", str(tmp_path / "missing")]) == 2


def test_cli_export_past_head_is_an_error(
    source: ListSource, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "log.jsonl"
    _export_file(source, log)
    assert main(["export", "--file", str(log), "--out", str(tmp_path / "a"), "--upto", "11"]) == 2
    assert "log ends at sequence 10" in capsys.readouterr().err


def test_cli_export_tampered_log_fails(
    source: ListSource, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source.rows[1] = replace(source.rows[1], event=canonicalize(make_event(99).to_dict()).decode())
    log = tmp_path / "log.jsonl"
    _export_file(source, log)
    assert main(["export", "--file", str(log), "--out", str(tmp_path / "a"), "--upto", "5"]) == 1
    assert "FAILED: link 2" in capsys.readouterr().err


def test_cli_recorded_before_needs_database(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["export", "--file", "x", "--out", str(tmp_path),
              "--recorded-before", datetime.now(UTC).isoformat()])  # fmt: skip
    with pytest.raises(SystemExit):
        main(["export", "--file", "x", "--out", str(tmp_path),
              "--recorded-before", "2024-01-01T00:00:00"])  # fmt: skip
