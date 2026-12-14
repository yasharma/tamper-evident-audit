"""Outbox command line: ``python -m tamper_evident_audit.outbox {install,relay,requeue}``.

* ``install`` creates the ``audit_outbox`` table in the sender's database;
* ``relay`` delivers outbox rows to the audit service until interrupted;
* ``requeue`` makes parked (refused) rows due again after the cause is fixed.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
from collections.abc import Sequence
from typing import Any


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.outbox",
        description="Manage the audit outbox in a sender's database and relay it.",
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL"),
        help="the sender's database (default: $DATABASE_URL)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install", help="create the audit_outbox table")
    commands.add_parser("requeue", help="retry rows the service refused")
    relay = commands.add_parser("relay", help="deliver outbox rows until interrupted")
    relay.add_argument(
        "--service-url",
        default=os.environ.get("AUDIT_SERVICE_URL"),
        help="audit service root URL (default: $AUDIT_SERVICE_URL)",
    )
    relay.add_argument("--batch-size", type=int, default=100, help="rows per pass")
    relay.add_argument(
        "--poll-interval", type=float, default=1.0, help="seconds between idle passes"
    )
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("no database given: pass --database-url or set DATABASE_URL")
    if args.command == "relay":
        if not args.service_url:
            parser.error("no service given: pass --service-url or set AUDIT_SERVICE_URL")
        if args.batch_size < 1:
            parser.error("--batch-size must be at least 1")
        if args.poll_interval <= 0:
            parser.error("--poll-interval must be positive")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    import psycopg

    from ..client import AuditClient
    from .relay import Relay, requeue_failed
    from .table import create_outbox_table

    def connect() -> psycopg.Connection[Any]:
        return psycopg.connect(args.database_url, autocommit=True)

    if args.command == "install":
        with connect() as conn:
            create_outbox_table(conn)
        print("audit_outbox is ready")
        return 0
    if args.command == "requeue":
        with connect() as conn:
            count = requeue_failed(conn)
        print(f"requeued {count} row{'s' if count != 1 else ''}")
        return 0

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    relay = Relay(AuditClient(args.service_url, max_attempts=2), batch_size=args.batch_size)
    relay.run(connect, poll_interval=args.poll_interval, stop=stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
