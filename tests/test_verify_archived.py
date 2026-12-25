"""Tests for verifying a log whose prefix has been moved to an archive."""

from __future__ import annotations

import io
import json
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from tamper_evident_audit import AuditEvent, HashChain, canonicalize
from tamper_evident_audit.archive import (
    ArchiveError,
    archive_link_at,
    export_segment,
    list_manifests,
)
from tamper_evident_audit.verify import StoredEntry, verify_source
from tamper_evident_audit.verify.__main__ import main
from tamper_evident_audit.verify.sources import JsonLinesSource
from tamper_evident_audit.verify.state import load_state, save_state

COUNT = 10
ARCHIVED = 6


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
            "details": {"n": n},
        }
    )


def build(count: int = COUNT) -> list[StoredEntry]:
    chain = HashChain()
    out = []
    for n in range(1, count + 1):
        event = make_event(n)
        out.append(StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode()))
    return out


class ListSource:
    """In-memory source behaving like the database (rows keyed by sequence)."""

    def __init__(self, entries: list[StoredEntry]) -> None:
        self.rows = sorted(entries, key=lambda e: e.link.sequence)

    def head_sequence(self) -> int:
        return max((e.link.sequence for e in self.rows), default=0)

    def entry_at(self, sequence: int) -> StoredEntry | None:
        return next((e for e in self.rows if e.link.sequence == sequence), None)

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        yield from (e for e in self.rows if after < e.link.sequence <= upto)

    def prune(self, upto: int) -> ListSource:
        """The same log with entries up to ``upto`` removed (as retention would)."""
        return ListSource([e for e in self.rows if e.link.sequence > upto])


@pytest.fixture
def entries() -> list[StoredEntry]:
    return build()


@pytest.fixture
def archive(entries: list[StoredEntry], tmp_path: Path) -> Path:
    directory = tmp_path / "archive"
    source = ListSource(entries)
    head = export_segment(source, directory, 1, 4).head
    export_segment(source, directory, 5, ARCHIVED, expected_anchor=head)
    return directory


def head_of(entries: list[StoredEntry], sequence: int = ARCHIVED):
    return entries[sequence - 1].link


# --- verify_source --------------------------------------------------------------------


def test_full_log_verifies_from_archive_head(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries), archived=head_of(entries))
    assert report.ok, report.error
    assert report.checked == COUNT - ARCHIVED
    assert report.first_sequence == ARCHIVED + 1
    assert report.head == entries[-1].link
    assert report.archived_sequence == ARCHIVED
    assert report.to_dict()["archived_sequence"] == ARCHIVED


def test_pruned_log_verifies_from_archive_head(entries: list[StoredEntry]) -> None:
    source = ListSource(entries).prune(ARCHIVED)
    report = verify_source(source, archived=head_of(entries))
    assert report.ok, report.error
    assert report.checked == COUNT - ARCHIVED


def test_partly_pruned_log_verifies(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries).prune(3), archived=head_of(entries))
    assert report.ok, report.error


def test_without_archive_a_pruned_log_fails(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries).prune(ARCHIVED))
    assert not report.ok and report.error is not None
    assert report.error.sequence == ARCHIVED + 1


def test_gap_between_archive_and_log_is_detected(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries).prune(ARCHIVED + 1), archived=head_of(entries))
    assert not report.ok and report.error is not None
    assert report.error.sequence == ARCHIVED + 2


def test_log_differing_from_archive_head_is_detected(entries: list[StoredEntry]) -> None:
    forged = HashChain()
    other = [forged.append(make_event(100 + n)) for n in range(ARCHIVED)][-1]
    report = verify_source(ListSource(entries), archived=other)
    assert not report.ok and report.error is not None
    assert report.error.sequence == ARCHIVED
    assert "archive's head" in report.error.message


def test_log_not_continuing_archive_is_detected(entries: list[StoredEntry]) -> None:
    forged = HashChain()
    other = [forged.append(make_event(100 + n)) for n in range(ARCHIVED)][-1]
    report = verify_source(ListSource(entries).prune(ARCHIVED), archived=other)
    assert not report.ok and report.error is not None
    assert report.error.sequence == ARCHIVED + 1


def test_log_ending_inside_archive_is_detected(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries[:4]), archived=head_of(entries))
    assert not report.ok and report.error is not None
    assert "before the archive's head" in report.error.message


def test_log_ending_at_archive_head_verifies(entries: list[StoredEntry]) -> None:
    report = verify_source(ListSource(entries[:ARCHIVED]), archived=head_of(entries))
    assert report.ok and report.checked == 0 and report.head == head_of(entries)


def test_incremental_after_archive_on_pruned_log(entries: list[StoredEntry]) -> None:
    source = ListSource(entries).prune(ARCHIVED)
    report = verify_source(source, trusted=head_of(entries, 8), archived=head_of(entries))
    assert report.ok and report.incremental and report.checked == COUNT - 8


def test_full_with_archive_still_checks_trusted(entries: list[StoredEntry]) -> None:
    trusted = replace(head_of(entries, 8), entry_hash="0" * 64)
    report = verify_source(
        ListSource(entries).prune(ARCHIVED),
        trusted=trusted,
        full=True,
        archived=head_of(entries),
    )
    assert not report.ok and report.error is not None and report.error.sequence == 8


def test_trusted_inside_archive_is_refused(entries: list[StoredEntry]) -> None:
    with pytest.raises(ValueError, match="inside the archive"):
        verify_source(ListSource(entries), trusted=head_of(entries, 3), archived=head_of(entries))


# --- archive_link_at and JSON Lines ---------------------------------------------------


def test_archive_link_at(entries: list[StoredEntry], archive: Path) -> None:
    for sequence in (1, 4, 5, ARCHIVED):
        assert archive_link_at(archive, sequence) == head_of(entries, sequence)
    assert archive_link_at(archive, ARCHIVED + 1) is None
    assert archive_link_at(archive, 0) is None


def test_archive_link_at_rejects_truncated_segment(archive: Path) -> None:
    data = archive / list_manifests(archive)[0].name.replace(".manifest.json", ".jsonl")
    data.write_text(data.read_text().splitlines()[0] + "\n")
    with pytest.raises(ArchiveError, match="no line for sequence 3"):
        archive_link_at(archive, 3)


def export_lines(entries: list[StoredEntry]) -> list[str]:
    return [json.dumps({"event": json.loads(str(e.event)), **e.link.to_dict()}) for e in entries]


def test_jsonl_source_starting_after_archive(entries: list[StoredEntry]) -> None:
    text = "\n".join(export_lines(entries[ARCHIVED:])) + "\n"
    source = JsonLinesSource(io.StringIO(text))
    assert [e.link.sequence for e in source.entries(ARCHIVED, COUNT)] == list(
        range(ARCHIVED + 1, COUNT + 1)
    )
    report = verify_source(source, archived=head_of(entries))
    assert report.ok and report.checked == COUNT - ARCHIVED


# --- CLI ------------------------------------------------------------------------------


def write_log(path: Path, entries: list[StoredEntry]) -> Path:
    path.write_text("\n".join(export_lines(entries)) + "\n")
    return path


def test_cli_verifies_pruned_log_with_archive(
    entries: list[StoredEntry], archive: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries[ARCHIVED:])
    state = tmp_path / "state.json"
    assert main(["--file", str(log), "--archive", str(archive), "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(
        f"OK (full, archived up to {ARCHIVED}): verified {COUNT - ARCHIVED} entries"
    )
    assert load_state(state) == entries[-1].link


def test_cli_pruned_log_without_archive_fails(
    entries: list[StoredEntry], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries[ARCHIVED:])
    assert main(["--file", str(log)]) == 1
    assert capsys.readouterr().out.startswith("FAILED (full)")


def test_cli_state_inside_archive_is_checked_against_it(
    entries: list[StoredEntry], archive: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries[ARCHIVED:])
    state = tmp_path / "state.json"
    save_state(state, head_of(entries, 3))
    args = ["--file", str(log), "--archive", str(archive), "--state", str(state), "--json"]
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and report["mode"] == "full" and report["archived_sequence"] == ARCHIVED
    assert load_state(state) == entries[-1].link

    # A state file with a bad entry_hash is rejected on load, so forge a consistent link.
    forged = HashChain()
    for n in range(3):
        link = forged.append(make_event(200 + n))
    save_state(state, link)
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and report["stage"] == "archive"
    assert "differs from the previously verified link" in report["error"]["message"]


def test_cli_incremental_after_archive(
    entries: list[StoredEntry], archive: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries[ARCHIVED:])
    state = tmp_path / "state.json"
    save_state(state, head_of(entries, 8))
    assert main(["--file", str(log), "--archive", str(archive), "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"OK (incremental, archived up to {ARCHIVED}): verified 2 entries")


def test_cli_tampered_archive_fails(
    entries: list[StoredEntry], archive: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries[ARCHIVED:])
    list_manifests(archive)[0].with_suffix("").with_suffix(".jsonl").write_text("{}\n")
    assert main(["--file", str(log), "--archive", str(archive)]) == 1
    assert capsys.readouterr().out.startswith("FAILED (archive): ")


def test_cli_empty_archive_is_plain_verification(
    entries: list[StoredEntry], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = write_log(tmp_path / "log.jsonl", entries)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["--file", str(log), "--archive", str(empty)]) == 0
    assert capsys.readouterr().out.startswith(f"OK (full): verified {COUNT} entries")


def test_cli_archive_must_be_a_directory(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--file", "-", "--archive", str(tmp_path / "missing")])
    assert exc.value.code == 2
