"""Tests for the chain verifier: core checks, state file, JSON Lines source and CLI."""

from __future__ import annotations

import io
import json
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tamper_evident_audit import AuditEvent, ChainLink, HashChain, canonicalize
from tamper_evident_audit.verify import StoredEntry, check_entry, verify_source
from tamper_evident_audit.verify.__main__ import main
from tamper_evident_audit.verify.sources import JsonLinesSource, SourceError
from tamper_evident_audit.verify.state import STATE_FORMAT, StateError, load_state, save_state


def make_event(n: int) -> AuditEvent:
    return AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": f"2024-01-31T12:00:{n % 60:02d}Z",
            "actor": {"type": "user", "id": f"u-{n}"},
            "action": "document.delete",
            "resource": {"type": "document", "id": f"doc-{n}"},
            "outcome": "success",
            "context": {"source": "files-api", "tenant_id": "t-1"},
            "details": {"n": n},
        }
    )


def columns(event: AuditEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "occurred_at": event.occurred_at,
        "actor_type": event.actor.type.value,
        "actor_id": event.actor.id,
        "action": event.action,
        "resource_type": event.resource.type,
        "resource_id": event.resource.id,
        "outcome": event.outcome.value,
        "source": event.context.source,
        "tenant_id": event.context.tenant_id,
    }


def build(count: int) -> list[StoredEntry]:
    chain = HashChain()
    out = []
    for n in range(1, count + 1):
        event = make_event(n)
        link = chain.append(event)
        out.append(StoredEntry(link, canonicalize(event.to_dict()).decode(), columns(event)))
    return out


class ListSource:
    """In-memory source behaving like the database (rows keyed by sequence)."""

    def __init__(self, entries: list[StoredEntry]) -> None:
        self.rows = list(entries)

    def head_sequence(self) -> int:
        return max((e.link.sequence for e in self.rows), default=0)

    def entry_at(self, sequence: int) -> StoredEntry | None:
        return next((e for e in self.rows if e.link.sequence == sequence), None)

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        rows = sorted(self.rows, key=lambda e: e.link.sequence)
        yield from (e for e in rows if after < e.link.sequence <= upto)


# --- core -----------------------------------------------------------------------------


def test_full_verification_of_intact_log() -> None:
    entries = build(5)
    report = verify_source(ListSource(entries))
    assert report.ok
    assert (report.checked, report.first_sequence) == (5, 1)
    assert report.head == entries[-1].link
    assert not report.incremental


def test_empty_log_verifies() -> None:
    report = verify_source(ListSource([]))
    assert report.ok and report.checked == 0 and report.head is None


def test_edited_event_is_reported_at_its_sequence() -> None:
    entries = build(5)
    doc = json.loads(entries[2].event)  # type: ignore[arg-type]
    doc["outcome"] = "failure"
    tampered = canonicalize(doc).decode()
    entries[2] = replace(entries[2], event=tampered, columns=None)
    report = verify_source(ListSource(entries))
    assert not report.ok
    assert report.error is not None and report.error.sequence == 3
    assert "event_digest" in report.error.message
    assert report.checked == 2 and report.head == entries[1].link


def test_deleted_row_is_a_gap() -> None:
    entries = build(5)
    del entries[2]
    report = verify_source(ListSource(entries))
    assert report.error is not None and report.error.sequence == 4
    assert "expected sequence 3" in report.error.message


def test_non_canonical_text_is_rejected() -> None:
    entries = build(2)
    pretty = json.dumps(json.loads(entries[0].event), indent=1)  # type: ignore[arg-type]
    entries[0] = replace(entries[0], event=pretty)
    report = verify_source(ListSource(entries))
    assert report.error is not None and report.error.sequence == 1
    assert "canonical" in report.error.message


@pytest.mark.parametrize("raw", ["not json", "[]", '{"event_id": "x"}'])
def test_invalid_stored_event_is_reported(raw: str) -> None:
    entries = build(2)
    entries[1] = replace(entries[1], event=raw)
    report = verify_source(ListSource(entries))
    assert report.error is not None and report.error.sequence == 2
    assert "not valid" in report.error.message


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("actor_id", "someone-else"),
        ("occurred_at", datetime(2000, 1, 1, tzinfo=UTC)),
        ("tenant_id", None),
        ("event_id", str(uuid.UUID(int=999))),
    ],
)
def test_query_column_mismatch_is_reported(name: str, value: Any) -> None:
    entries = build(3)
    entries[1] = replace(entries[1], columns={**entries[1].columns, name: value})  # type: ignore[dict-item]
    report = verify_source(ListSource(entries))
    assert report.error is not None and report.error.sequence == 2
    assert f"column {name}" in report.error.message


def test_check_entry_accepts_parsed_mapping() -> None:
    event = make_event(1)
    link = HashChain().append(event)
    assert check_entry(StoredEntry(link, event.to_dict())) == event


def test_rewritten_tail_is_consistent_but_differs_from_trusted() -> None:
    entries = build(5)
    trusted = entries[3].link
    # Rewrite from sequence 3 on and recompute every link: the chain alone verifies.
    chain = HashChain(entries[1].link)
    rewritten = entries[:2]
    for n in range(3, 6):
        event = make_event(n + 100)
        rewritten.append(StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode()))
    assert verify_source(ListSource(rewritten)).ok
    for full in (False, True):
        report = verify_source(ListSource(rewritten), trusted=trusted, full=full)
        assert report.error is not None and report.error.sequence == 4
        assert "previously verified" in report.error.message


def test_incremental_verifies_only_new_entries() -> None:
    entries = build(6)
    report = verify_source(ListSource(entries), trusted=entries[3].link)
    assert report.ok and report.incremental
    assert (report.checked, report.first_sequence) == (2, 5)
    assert report.head == entries[-1].link


def test_incremental_with_nothing_new() -> None:
    entries = build(3)
    report = verify_source(ListSource(entries), trusted=entries[-1].link)
    assert report.ok and report.checked == 0 and report.first_sequence is None
    assert report.head == entries[-1].link


def test_incremental_detects_truncation() -> None:
    entries = build(5)
    report = verify_source(ListSource(entries[:3]), trusted=entries[4].link)
    assert report.error is not None and report.error.sequence == 5
    assert "verified before" in report.error.message
    full = verify_source(ListSource(entries[:3]), trusted=entries[4].link, full=True)
    assert full.error is not None and "verified before" in full.error.message


def test_incremental_detects_edited_trusted_entry() -> None:
    entries = build(3)
    doc = json.loads(entries[1].event)  # type: ignore[arg-type]
    doc["action"] = "document.read"
    entries[1] = replace(entries[1], event=canonicalize(doc).decode(), columns=None)
    report = verify_source(ListSource(entries), trusted=entries[1].link)
    assert report.error is not None and report.error.sequence == 2


def test_incremental_detects_missing_trusted_row() -> None:
    entries = build(3)
    report = verify_source(ListSource([entries[0], entries[2]]), trusted=entries[1].link)
    assert report.error is not None and "missing" in report.error.message


def test_report_to_dict() -> None:
    entries = build(2)
    doc = verify_source(ListSource(entries)).to_dict()
    assert doc == {
        "ok": True,
        "mode": "full",
        "checked": 2,
        "first_sequence": 1,
        "head": entries[1].link.to_dict(),
        "archived_sequence": None,
        "error": None,
    }


# --- state file ---------------------------------------------------------------------


def test_state_round_trip(tmp_path: Path) -> None:
    link = build(2)[1].link
    path = tmp_path / "state.json"
    assert load_state(path) is None
    save_state(path, link)
    assert load_state(path) == link
    assert json.loads(path.read_text())["format"] == STATE_FORMAT
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        json.dumps({"format": "other", "head": {}}),
        json.dumps({"format": STATE_FORMAT}),
        json.dumps({"format": STATE_FORMAT, "head": {"sequence": 0}}),
    ],
)
def test_bad_state_file_is_rejected(tmp_path: Path, content: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(content)
    with pytest.raises(StateError):
        load_state(path)


def test_state_with_wrong_entry_hash_is_rejected(tmp_path: Path) -> None:
    link = build(1)[0].link
    path = tmp_path / "state.json"
    save_state(path, replace(link, entry_hash="a" * 64))
    with pytest.raises(StateError, match="entry_hash"):
        load_state(path)


# --- JSON Lines source and CLI ---------------------------------------------------------


def export_lines(count: int) -> list[str]:
    chain = HashChain()
    lines = []
    for n in range(1, count + 1):
        event = make_event(n)
        result = {"event": event.to_dict(), **chain.append(event).to_dict()}
        result["recorded_at"] = "2024-01-31T12:00:00.000000Z"
        lines.append(json.dumps(result))
    return lines


def write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n")
    return path


def test_jsonl_source_verifies_export() -> None:
    source = JsonLinesSource(io.StringIO("\n".join(export_lines(4)) + "\n\n"))
    report = verify_source(source)
    assert report.ok and report.checked == 4


def test_jsonl_reordered_lines_are_detected() -> None:
    lines = export_lines(4)
    lines[1], lines[2] = lines[2], lines[1]
    report = verify_source(JsonLinesSource(io.StringIO("\n".join(lines))))
    assert report.error is not None and report.error.sequence == 3


@pytest.mark.parametrize(
    "line", ["nope", "[]", '{"event": {}}', '{"event": {}, "sequence": 1, "prev_hash": 1}']
)
def test_jsonl_malformed_line(line: str) -> None:
    with pytest.raises(SourceError, match="line 2"):
        JsonLinesSource(io.StringIO(export_lines(1)[0] + "\n" + line + "\n"))


def test_cli_full_then_incremental(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lines = export_lines(5)
    state = tmp_path / "state.json"
    export = write(tmp_path / "log.jsonl", lines[:3])
    assert main(["--file", str(export), "--state", str(state)]) == 0
    assert capsys.readouterr().out.startswith("OK (full): verified 3 entries (sequences 1-3)")
    assert load_state(state) is not None

    write(export, lines)
    assert main(["--file", str(export), "--state", str(state), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "incremental" and report["checked"] == 2
    assert report["first_sequence"] == 4 and report["head"]["sequence"] == 5
    saved = load_state(state)
    assert saved is not None and saved.sequence == 5


def test_cli_reports_failure_and_keeps_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = export_lines(3)
    state = tmp_path / "state.json"
    export = write(tmp_path / "log.jsonl", lines)
    assert main(["--file", str(export), "--state", str(state)]) == 0
    before = load_state(state)
    capsys.readouterr()

    doc = json.loads(lines[1])
    doc["event"]["outcome"] = "denied"
    write(export, [lines[0], json.dumps(doc), lines[2]])
    assert main(["--file", str(export), "--state", str(state), "--full"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("FAILED (full): link 2: event_digest does not match the event")
    assert load_state(state) == before


def test_cli_empty_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state = tmp_path / "state.json"
    assert main(["--file", str(write(tmp_path / "e.jsonl", [])), "--state", str(state)]) == 0
    assert "log is empty" in capsys.readouterr().out
    assert not state.exists()


def test_cli_reads_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(export_lines(2))))
    assert main(["--file", "-"]) == 0
    assert "verified 2 entries" in capsys.readouterr().out


def test_cli_input_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--file", str(tmp_path / "missing.jsonl")]) == 2
    bad = write(tmp_path / "bad.jsonl", ["nope"])
    assert main(["--file", str(bad)]) == 2
    good = write(tmp_path / "good.jsonl", export_lines(1))
    state = tmp_path / "state.json"
    state.write_text("{}")
    assert main(["--file", str(good), "--state", str(state)]) == 2
    assert capsys.readouterr().err.count("error:") == 3


def test_cli_requires_a_log(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


def test_cli_rejects_bad_batch_size() -> None:
    with pytest.raises(SystemExit):
        main(["--file", "x", "--batch-size", "0"])


def test_chainlink_equality_is_used_for_trust() -> None:
    link = build(1)[0].link
    assert link == ChainLink(**link.to_dict())
