"""Archiving of old log entries into self-verifying segment files.

An *archive* is a directory of *segments*. Each segment covers a contiguous range of
sequence numbers and is two files:

* ``segment-<first>-<last>.jsonl``: one entry per line, in sequence order, holding the
  chain link and the exact stored canonical event text::

      {"canonical_event": "{...}", "entry_hash": "…", "event_digest": "…",
       "prev_hash": "…", "sequence": 7}

* ``segment-<first>-<last>.manifest.json``: what the segment claims to hold: the range,
  the entry count, the SHA-256 and size of the ``.jsonl`` file, the *anchor* (the link
  just before the segment, ``null`` for a segment starting at sequence 1) and the
  *head* (the segment's last link).

A segment verifies on its own (file digest, every event canonical, every link
recomputed from the anchor), and consecutive segments verify together because each
segment's anchor is the previous segment's head. So an archive starting at sequence 1
proves the whole archived prefix of the chain, and the last head can be compared with
a signed checkpoint or the live log.

Export reads through any :class:`~tamper_evident_audit.verify.EntrySource` and checks
every entry exactly like the verifier before writing it, so a tampered log is never
archived. Files are written to a temporary name and renamed, the manifest last, so a
crash never leaves a manifest pointing at a partial segment.

Command line: ``python -m tamper_evident_audit.archive --help``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import Any

from ..canonical import canonicalize
from ..chain import ChainLink, event_digest, verify_chain
from ..errors import ChainError
from ..schema import AuditEvent
from ..verify import EntrySource, StoredEntry, check_entry

__all__ = [
    "MANIFEST_FORMAT",
    "ArchiveError",
    "ArchiveReport",
    "Manifest",
    "archive_head",
    "archive_link_at",
    "export_segment",
    "list_manifests",
    "read_manifest",
    "verify_archive",
    "verify_segment",
]

#: Value of a manifest's ``format`` field.
MANIFEST_FORMAT = "tamper-evident-audit/archive-segment/v1"

_STEM = re.compile(r"segment-(?P<first>\d{12})-(?P<last>\d{12})")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class ArchiveError(ValueError):
    """Raised when a segment cannot be written, or an archive file is malformed."""


@dataclass(frozen=True, slots=True)
class Manifest:
    """The description of one segment, as stored in its ``.manifest.json`` file."""

    first_sequence: int
    last_sequence: int
    count: int
    anchor: ChainLink | None
    head: ChainLink
    sha256: str
    size: int
    created_at: str

    @property
    def stem(self) -> str:
        """Common file name stem of the segment's two files."""
        return segment_stem(self.first_sequence, self.last_sequence)

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form, as written to the manifest file."""
        return {
            "format": MANIFEST_FORMAT,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "count": self.count,
            "anchor": self.anchor.to_dict() if self.anchor else None,
            "head": self.head.to_dict(),
            "file": f"{self.stem}.jsonl",
            "sha256": self.sha256,
            "size": self.size,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class ArchiveReport:
    """Outcome of verifying an archive directory.

    ``segments`` and ``entries`` count what verified; ``head`` is the last verified
    link; ``error`` describes the first problem, or is ``None`` if all verified.
    """

    segments: int
    entries: int
    first_sequence: int | None
    head: ChainLink | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Whether the archive verified."""
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary, as printed by ``--json``."""
        return {
            "ok": self.ok,
            "segments": self.segments,
            "entries": self.entries,
            "first_sequence": self.first_sequence,
            "head": self.head.to_dict() if self.head else None,
            "error": self.error,
        }


def segment_stem(first: int, last: int) -> str:
    """File name stem for a segment covering ``first``..``last`` (zero-padded, sortable)."""
    return f"segment-{first:012d}-{last:012d}"


# --- reading --------------------------------------------------------------------------


def _link(doc: Any, what: str) -> ChainLink:
    if not isinstance(doc, dict):
        raise ValueError(f"{what} must be an object")
    sequence = doc.get("sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError(f"{what}.sequence must be an integer")
    hashes = [doc.get(k) for k in ("prev_hash", "event_digest", "entry_hash")]
    if not all(isinstance(h, str) and _HEX64.fullmatch(h) for h in hashes):
        raise ValueError(f"{what} hashes must be 64 lowercase hex characters")
    link = ChainLink(sequence, *hashes)
    if ChainLink.create(sequence, link.prev_hash, link.event_digest) != link:
        raise ValueError(f"{what}.entry_hash does not match the link")
    return link


def read_manifest(path: Path) -> Manifest:
    """Read and check the shape of a manifest file.

    Raises :class:`ArchiveError` if it is unreadable or malformed. The segment it
    describes is not read; use :func:`verify_segment` for that.
    """
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("format") != MANIFEST_FORMAT:
            raise ValueError(f"format must be {MANIFEST_FORMAT!r}")
        ints = [doc.get(k) for k in ("first_sequence", "last_sequence", "count", "size")]
        if any(isinstance(v, bool) or not isinstance(v, int) for v in ints):
            raise ValueError("first_sequence, last_sequence, count and size must be integers")
        first, last, count, size = ints
        anchor = None if doc.get("anchor") is None else _link(doc["anchor"], "anchor")
        head = _link(doc.get("head"), "head")
        sha = doc.get("sha256")
        if not isinstance(sha, str) or not _HEX64.fullmatch(sha):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        created = doc.get("created_at")
        if not isinstance(created, str):
            raise ValueError("created_at must be a string")
    except (OSError, ValueError) as exc:
        raise ArchiveError(f"manifest {path} is not valid: {exc}") from exc
    manifest = Manifest(first, last, count, anchor, head, sha, size, created)
    problem = _shape_problem(manifest)
    if problem is None and doc.get("file") != f"{manifest.stem}.jsonl":
        problem = "file does not match the sequence range"
    if problem is None and path.name != f"{manifest.stem}.manifest.json":
        problem = "file name does not match the sequence range"
    if problem:
        raise ArchiveError(f"manifest {path} is not valid: {problem}")
    return manifest


def _shape_problem(m: Manifest) -> str | None:
    if not 1 <= m.first_sequence <= m.last_sequence:
        return "sequence range is empty or starts before 1"
    if m.count != m.last_sequence - m.first_sequence + 1:
        return "count does not match the sequence range"
    if m.head.sequence != m.last_sequence:
        return "head is not at last_sequence"
    if (m.anchor is None) != (m.first_sequence == 1):
        return "anchor must be null exactly when the segment starts at sequence 1"
    if m.anchor is not None and m.anchor.sequence != m.first_sequence - 1:
        return "anchor is not just before first_sequence"
    return None


def _entry_from_line(line: str) -> StoredEntry:
    doc = json.loads(line)
    if not isinstance(doc, dict) or not isinstance(doc.get("canonical_event"), str):
        raise ValueError("expected an object with a 'canonical_event' string")
    return StoredEntry(_link_unchecked(doc), doc["canonical_event"])


def _link_unchecked(doc: dict[str, Any]) -> ChainLink:
    # Hashes are recomputed by verify_chain, so only the types are checked here.
    sequence = doc.get("sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("'sequence' must be an integer")
    hashes = [doc.get(k) for k in ("prev_hash", "event_digest", "entry_hash")]
    if not all(isinstance(h, str) for h in hashes):
        raise ValueError("'prev_hash', 'event_digest' and 'entry_hash' must be strings")
    return ChainLink(sequence, *hashes)


def verify_segment(directory: Path, manifest: Manifest) -> None:
    """Check the segment ``manifest`` describes, in ``directory``.

    Checks the file's size and SHA-256, that it holds exactly the entries
    ``first_sequence``..``last_sequence``, that every event is valid and canonical, and
    that every link recomputes from the anchor and ends at the head. Raises
    :class:`ChainError` for a broken chain and :class:`ArchiveError` for a missing or
    altered file.
    """
    path = directory / f"{manifest.stem}.jsonl"
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ArchiveError(f"cannot read segment {path}: {exc}") from exc
    if len(data) != manifest.size or hashlib.sha256(data).hexdigest() != manifest.sha256:
        raise ArchiveError(f"segment {path.name} does not match its manifest digest")

    def entries() -> Iterator[tuple[AuditEvent, ChainLink]]:
        for number, line in enumerate(data.decode("utf-8").splitlines(), start=1):
            try:
                entry = _entry_from_line(line)
            except ValueError as exc:
                raise ArchiveError(f"segment {path.name} line {number}: {exc}") from exc
            yield check_entry(entry), entry.link

    try:
        last = verify_chain(entries(), start=manifest.anchor)
    except UnicodeDecodeError as exc:
        raise ArchiveError(f"segment {path.name} is not UTF-8") from exc
    if last != manifest.head:
        raise ChainError(manifest.last_sequence, "segment does not end at its manifest's head")


def list_manifests(directory: Path) -> list[Path]:
    """Manifest files in ``directory``, in sequence order."""
    return sorted(directory.glob("segment-*.manifest.json"))


def verify_archive(directory: Path, *, anchor: ChainLink | None = None) -> ArchiveReport:
    """Verify every segment in ``directory`` and that they join into one chain.

    The first segment must start at sequence 1, or directly after ``anchor`` (a trusted
    link) if given. Each later segment must start where the previous one ended, with
    its anchor equal to the previous head. Never raises for a bad archive; the first
    problem is in the report.
    """
    segments = entries = 0
    first: int | None = None
    head = anchor
    try:
        for path in list_manifests(directory):
            manifest = read_manifest(path)
            if manifest.anchor != head:
                expected = head.sequence + 1 if head else 1
                raise ArchiveError(
                    f"{path.name}: does not continue the chain "
                    f"(expected a segment starting at sequence {expected})"
                )
            verify_segment(directory, manifest)
            segments += 1
            entries += manifest.count
            first = manifest.first_sequence if first is None else first
            head = manifest.head
    except (ArchiveError, ChainError) as exc:
        return ArchiveReport(segments, entries, first, head, str(exc))
    return ArchiveReport(segments, entries, first, head)


def archive_head(directory: Path) -> ChainLink | None:
    """Head link of the newest segment in ``directory`` (``None`` if it has none).

    Only the newest manifest is read; run :func:`verify_archive` to check the rest.
    """
    manifests = list_manifests(directory)
    return read_manifest(manifests[-1]).head if manifests else None


def archive_link_at(directory: Path, sequence: int) -> ChainLink | None:
    """The link stored in the archive for ``sequence``, or ``None`` if no segment has it.

    Reads only the segment covering ``sequence`` and does not verify it; run
    :func:`verify_archive` first if the answer is to be trusted. Raises
    :class:`ArchiveError` if that segment's files are malformed.
    """
    for path in list_manifests(directory):
        manifest = read_manifest(path)
        if not manifest.first_sequence <= sequence <= manifest.last_sequence:
            continue
        data_path = directory / f"{manifest.stem}.jsonl"
        try:
            with data_path.open(encoding="utf-8") as handle:
                line = next(islice(handle, sequence - manifest.first_sequence, None), None)
            if line is None:
                raise ValueError(f"has no line for sequence {sequence}")
            link = _entry_from_line(line).link
        except (OSError, ValueError) as exc:
            raise ArchiveError(f"segment {data_path.name}: {exc}") from exc
        if link.sequence != sequence:
            raise ArchiveError(f"segment {data_path.name}: line for {sequence} is out of order")
        return link
    return None


# --- writing --------------------------------------------------------------------------


def _anchor_from(source: EntrySource, sequence: int) -> ChainLink | None:
    if sequence == 0:
        return None
    entry = source.entry_at(sequence)
    if entry is None:
        raise ChainError(sequence, "entry before the segment is missing")
    if event_digest(check_entry(entry)) != entry.link.event_digest:
        raise ChainError(sequence, "event_digest does not match the event")
    if ChainLink.create(sequence, entry.link.prev_hash, entry.link.event_digest) != entry.link:
        raise ChainError(sequence, "entry_hash does not match the link")
    return entry.link


def _write_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def export_segment(
    source: EntrySource,
    directory: Path,
    first: int,
    last: int,
    *,
    expected_anchor: ChainLink | None = None,
) -> Manifest:
    """Write entries ``first``..``last`` of ``source`` as a segment in ``directory``.

    Every entry is checked like the verifier does, and the chain is verified from the
    entry before ``first``. If ``expected_anchor`` is given (normally the head of the
    archive so far), the entry before ``first`` must be exactly that link, so an
    archive can only grow by continuing the history it already holds.

    Raises :class:`ChainError` if the log does not verify, and :class:`ArchiveError`
    for a bad range or if the segment's files already exist. Nothing is written unless
    every entry verified.
    """
    if not 1 <= first <= last:
        raise ArchiveError(f"bad range {first}..{last}")
    head_seq = source.head_sequence()
    if last > head_seq:
        raise ArchiveError(f"cannot archive up to {last}: the log ends at sequence {head_seq}")
    stem = segment_stem(first, last)
    data_path = directory / f"{stem}.jsonl"
    manifest_path = directory / f"{stem}.manifest.json"
    if data_path.exists() or manifest_path.exists():
        raise ArchiveError(f"segment {stem} already exists in {directory}")

    anchor = _anchor_from(source, first - 1)
    if expected_anchor is not None and anchor != expected_anchor:
        raise ChainError(first - 1, "entry differs from the archive's head")

    lines: list[bytes] = []

    def checked() -> Iterator[tuple[AuditEvent, ChainLink]]:
        # Some sources yield past ``upto``; take exactly the entries the segment holds.
        for entry in islice(source.entries(first - 1, last), last - first + 1):
            event = check_entry(entry)
            text = entry.event
            if not isinstance(text, str):  # parsed mapping: store its canonical form
                text = canonicalize(event.to_dict()).decode("utf-8")
            row = {"canonical_event": text, **entry.link.to_dict()}
            yield event, entry.link
            lines.append(json.dumps(row, sort_keys=True, ensure_ascii=False).encode("utf-8"))

    head = verify_chain(checked(), start=anchor)
    if head is None or head.sequence != last:
        end = head.sequence if head else first - 1
        raise ChainError(end + 1, "entry missing")

    data = b"".join(line + b"\n" for line in lines)
    manifest = Manifest(
        first_sequence=first,
        last_sequence=last,
        count=last - first + 1,
        anchor=anchor,
        head=head,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    directory.mkdir(parents=True, exist_ok=True)
    _write_atomic(data_path, data)
    text = json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n"
    _write_atomic(manifest_path, text.encode("utf-8"))
    return manifest
