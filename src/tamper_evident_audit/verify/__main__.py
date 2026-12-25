"""Command line: ``python -m tamper_evident_audit.verify``.

Exit status: 0 if the log verified, 1 if verification found a problem, 2 for usage,
state file, input or connection errors.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import IO

from ..archive import ArchiveError, archive_link_at, verify_archive
from ..chain import ChainLink
from . import EntrySource, VerifyReport, verify_source
from .sources import SourceError, open_source
from .state import StateError, load_state, save_state

__all__ = ["main"]


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.verify",
        description="Verify the audit log's hash chain, in full or incrementally.",
    )
    where = parser.add_mutually_exclusive_group()
    where.add_argument(
        "--database-url",
        help="libpq connection string or URL (default: $DATABASE_URL)",
    )
    where.add_argument(
        "--file",
        metavar="PATH",
        help="verify a JSON Lines export (one read API result per line; '-' for stdin)",
    )
    parser.add_argument(
        "--state",
        metavar="PATH",
        type=Path,
        help="state file: verify only entries after the link saved there, then save the "
        "new head (created on first use)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="verify from genesis even if the state file has a link (still checks it)",
    )
    parser.add_argument(
        "--archive",
        metavar="DIR",
        type=Path,
        help="archive directory holding the log's prefix: verify it, then verify the log "
        "from the archive's head (archived entries may be absent from the log)",
    )
    parser.add_argument(
        "--batch-size", type=int, default=1000, help="rows per database query (default 1000)"
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    if args.file is None and args.database_url is None:
        args.database_url = os.environ.get("DATABASE_URL")
        if not args.database_url:
            parser.error("no log given: pass --database-url or --file, or set DATABASE_URL")
    if args.batch_size < 1:
        parser.error("--batch-size must be at least 1")
    if args.archive is not None and not args.archive.is_dir():
        parser.error(f"--archive {args.archive} is not a directory")
    return args


def _print_report(report: VerifyReport, as_json: bool, out: IO[str]) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), sort_keys=True), file=out)
        return
    mode = "incremental" if report.incremental else "full"
    if report.archived_sequence is not None:
        mode += f", archived up to {report.archived_sequence}"
    span = (
        f"sequences {report.first_sequence}-{report.head.sequence}"
        if report.first_sequence is not None and report.head is not None
        else "no new entries"
    )
    if report.ok:
        head = (
            f"head {report.head.sequence} {report.head.entry_hash}"
            if report.head
            else "log is empty"
        )
        print(f"OK ({mode}): verified {report.checked} entries ({span}); {head}", file=out)
    else:
        print(
            f"FAILED ({mode}): {report.error}; {report.checked} entries verified before it",
            file=out,
        )


def _print_archive_failure(message: str, as_json: bool, out: IO[str]) -> None:
    if as_json:
        doc = {"ok": False, "stage": "archive", "error": {"sequence": None, "message": message}}
        print(json.dumps(doc, sort_keys=True), file=out)
    else:
        print(f"FAILED (archive): {message}", file=out)


def _check_archive(
    directory: Path, trusted: ChainLink | None
) -> tuple[ChainLink | None, ChainLink | None, str | None]:
    """Verify the archive; return ``(archive head, trusted link to use, error)``.

    A trusted link inside the archive is checked against it and then superseded by
    the archive's head, from which the log is verified.
    """
    report = verify_archive(directory)
    if not report.ok:
        return None, trusted, report.error
    head = report.head
    if head is None or trusted is None or trusted.sequence > head.sequence:
        return head, trusted, None
    if archive_link_at(directory, trusted.sequence) != trusted:
        problem = (
            f"link {trusted.sequence}: archived link differs from the previously verified link"
        )
        return head, trusted, problem
    return head, None, None


def _run(source: EntrySource, args: argparse.Namespace) -> int:
    trusted = load_state(args.state) if args.state else None
    archived: ChainLink | None = None
    if args.archive is not None:
        archived, trusted, problem = _check_archive(args.archive, trusted)
        if problem is not None:
            _print_archive_failure(problem, args.json, sys.stdout)
            return 1
    report = verify_source(source, trusted=trusted, full=args.full, archived=archived)
    _print_report(report, args.json, sys.stdout)
    if not report.ok:
        return 1
    if args.state and report.head is not None:
        save_state(args.state, report.head)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    try:
        with open_source(args.database_url, args.file, batch_size=args.batch_size) as source:
            return _run(source, args)
    except (OSError, ArchiveError, SourceError, StateError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
