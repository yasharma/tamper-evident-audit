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

from . import EntrySource, VerifyReport, verify_source
from .sources import JsonLinesSource, PostgresSource, SourceError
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
    return args


def _print_report(report: VerifyReport, as_json: bool, out: IO[str]) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), sort_keys=True), file=out)
        return
    mode = "incremental" if report.incremental else "full"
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


def _run(source: EntrySource, args: argparse.Namespace) -> int:
    trusted = load_state(args.state) if args.state else None
    report = verify_source(source, trusted=trusted, full=args.full)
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
        if args.file is not None:
            if args.file == "-":
                return _run(JsonLinesSource(sys.stdin), args)
            with open(args.file, encoding="utf-8") as stream:
                return _run(JsonLinesSource(stream), args)
        return _run_postgres(args)
    except (OSError, SourceError, StateError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run_postgres(args: argparse.Namespace) -> int:
    try:
        import psycopg
    except ImportError:
        print(
            "psycopg is not installed; install 'tamper-evident-audit[postgres]'",
            file=sys.stderr,
        )
        return 2
    try:
        with psycopg.connect(args.database_url, autocommit=True) as conn:
            conn.execute(b"SET default_transaction_read_only = on")
            return _run(PostgresSource(conn, batch_size=args.batch_size), args)
    except psycopg.Error as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
