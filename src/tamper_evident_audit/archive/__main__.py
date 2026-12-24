"""Command line: ``python -m tamper_evident_audit.archive``.

``export`` appends new segments to an archive directory, continuing from its newest
segment; ``verify`` checks a whole archive directory.

Exit status: 0 on success, 1 if the log or archive does not verify, 2 for usage,
input or connection errors.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from ..errors import ChainError
from ..verify import EntrySource
from ..verify.sources import PostgresSource, SourceError, open_source
from . import ArchiveError, Manifest, archive_head, export_segment, verify_archive

__all__ = ["last_sequence_recorded_before", "main", "plan_segments"]

_RECORDED_BEFORE = (
    b"SELECT coalesce("
    b"(SELECT min(sequence) FROM audit_events WHERE recorded_at >= %s) - 1, "
    b"(SELECT coalesce(max(sequence), 0) FROM audit_events))"
)


def last_sequence_recorded_before(conn: Any, when: datetime) -> int:
    """Highest ``N`` such that every entry up to ``N`` was recorded before ``when``.

    ``recorded_at`` is set from the database clock under the chain lock, so it normally
    rises with ``sequence``; taking the entry before the *first* one recorded at or
    after ``when`` stays correct even if the clock ever stepped back.
    """
    row = conn.execute(_RECORDED_BEFORE, (when,)).fetchone()
    return int(row[0]) if row else 0


def plan_segments(first: int, last: int, size: int) -> list[tuple[int, int]]:
    """Split ``first``..``last`` into ranges of at most ``size`` entries."""
    return [(start, min(start + size - 1, last)) for start in range(first, last + 1, size)]


def _parse_time(text: str) -> datetime:
    when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("timestamp needs a time zone, e.g. 2024-01-01T00:00:00Z")
    return when


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.archive",
        description="Archive old audit log entries into self-verifying segment files.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    export = commands.add_parser("export", help="append new segments to an archive directory")
    where = export.add_mutually_exclusive_group()
    where.add_argument("--database-url", help="libpq URL (default: $DATABASE_URL)")
    where.add_argument("--file", metavar="PATH", help="read a JSON Lines export instead")
    export.add_argument("--out", metavar="DIR", type=Path, required=True, help="archive directory")
    upto = export.add_mutually_exclusive_group(required=True)
    upto.add_argument("--upto", type=int, metavar="SEQ", help="archive up to this sequence")
    upto.add_argument(
        "--recorded-before",
        type=_parse_time,
        metavar="TIME",
        help="archive entries recorded before this RFC 3339 time (database only)",
    )
    export.add_argument(
        "--segment-size", type=int, default=100_000, help="entries per segment (default 100000)"
    )
    export.add_argument(
        "--batch-size", type=int, default=1000, help="rows per database query (default 1000)"
    )
    export.add_argument("--json", action="store_true", help="print written manifests as JSON")

    verify = commands.add_parser("verify", help="verify every segment in an archive directory")
    verify.add_argument("directory", type=Path, help="archive directory")
    verify.add_argument("--json", action="store_true", help="print the report as JSON")

    args = parser.parse_args(argv)
    if args.command == "export":
        if args.file is None and args.database_url is None:
            args.database_url = os.environ.get("DATABASE_URL")
            if not args.database_url:
                parser.error("no log given: pass --database-url or --file, or set DATABASE_URL")
        if args.recorded_before is not None and args.file is not None:
            parser.error("--recorded-before needs a database, not --file")
        if args.segment_size < 1 or args.batch_size < 1:
            parser.error("--segment-size and --batch-size must be at least 1")
        if args.upto is not None and args.upto < 0:
            parser.error("--upto must not be negative")
    return args


def _export(source: EntrySource, args: argparse.Namespace) -> list[Manifest]:
    if args.recorded_before is not None:
        if not isinstance(source, PostgresSource):
            raise SourceError("--recorded-before needs a database")
        upto = last_sequence_recorded_before(source.connection, args.recorded_before)
    else:
        upto = args.upto
    head = archive_head(args.out) if args.out.is_dir() else None
    written = []
    for first, last in plan_segments(head.sequence + 1 if head else 1, upto, args.segment_size):
        manifest = export_segment(source, args.out, first, last, expected_anchor=head)
        written.append(manifest)
        head = manifest.head
    return written


def _run_export(args: argparse.Namespace) -> int:
    try:
        with open_source(args.database_url, args.file, batch_size=args.batch_size) as source:
            written = _export(source, args)
    except ChainError as exc:
        print(f"FAILED: {exc}; nothing more was archived", file=sys.stderr)
        return 1
    except (OSError, SourceError, ArchiveError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([m.to_dict() for m in written], sort_keys=True))
        return 0
    if not written:
        print("nothing to archive")
    for m in written:
        print(f"wrote {m.stem} ({m.count} entries); head {m.head.sequence} {m.head.entry_hash}")
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    if not args.directory.is_dir():
        print(f"error: {args.directory} is not a directory", file=sys.stderr)
        return 2
    report = verify_archive(args.directory)
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    elif report.ok and report.head:
        print(
            f"OK: {report.segments} segments, {report.entries} entries "
            f"(sequences {report.first_sequence}-{report.head.sequence}); "
            f"head {report.head.sequence} {report.head.entry_hash}"
        )
    elif report.ok:
        print("OK: archive is empty")
    else:
        print(f"FAILED: {report.error}; {report.segments} segments verified before it")
    return 0 if report.ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    return _run_export(args) if args.command == "export" else _run_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
