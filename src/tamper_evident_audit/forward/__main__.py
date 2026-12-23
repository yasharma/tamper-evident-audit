"""Command line: ``python -m tamper_evident_audit.forward``.

Exit status: 0 when every entry up to the head was forwarded, 1 if a chain problem
stopped forwarding, 2 for usage, allowlist, state file, input, connection and delivery
errors. With ``--follow`` delivery errors are reported and retried instead.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO

from ..chain import ChainLink
from ..verify import EntrySource
from ..verify.sources import SourceError, open_source
from ..verify.state import StateError, load_state, save_state
from . import STATE_FORMAT, ForwardReport, forward
from .allowlist import EgressAllowlist, EgressDenied
from .sinks import HttpSink, Sink, SinkError, SyslogSink

__all__ = ["ALLOW_ENV", "TOKEN_ENV", "main"]

#: Environment variable with extra comma-separated allowlist entries.
ALLOW_ENV = "AUDIT_FORWARD_ALLOW"
#: Environment variable holding the HTTP collector's bearer token.
TOKEN_ENV = "AUDIT_FORWARD_TOKEN"  # noqa: S105 - a variable name, not a secret


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.forward",
        description="Forward new audit log entries to syslog or an HTTP collector.",
    )
    where = parser.add_mutually_exclusive_group()
    where.add_argument(
        "--database-url", help="libpq connection string or URL (default: $DATABASE_URL)"
    )
    where.add_argument(
        "--file", metavar="PATH", help="JSON Lines export of the read API ('-' for stdin)"
    )
    parser.add_argument(
        "--to",
        required=True,
        metavar="URL",
        help="destination: udp://, tcp:// or tls://HOST[:PORT] for syslog, or an http(s) URL",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help=f"allowed destination (repeat; also ${ALLOW_ENV}, comma-separated)",
    )
    parser.add_argument(
        "--state",
        type=Path,
        required=True,
        metavar="PATH",
        help="cursor file: forward entries after the link saved there (created on first use)",
    )
    parser.add_argument("--batch-size", type=int, default=100, help="entries per batch")
    parser.add_argument("--timeout", type=float, default=10.0, help="network timeout, seconds")
    parser.add_argument("--ca-file", type=Path, metavar="PATH", help="CA bundle for TLS / HTTPS")
    parser.add_argument("--hostname", default=socket.gethostname(), help="syslog HOSTNAME field")
    parser.add_argument("--app-name", default="tamper-evident-audit", help="syslog APP-NAME")
    parser.add_argument("--facility", type=int, default=13, help="syslog facility (default 13)")
    parser.add_argument(
        "--http-format", choices=("ndjson", "json"), default="ndjson", help="HTTP body format"
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="keep running, forwarding new entries every --interval seconds",
    )
    parser.add_argument("--interval", type=float, default=5.0, help="seconds between passes")
    parser.add_argument("--json", action="store_true", help="print reports as JSON")
    args = parser.parse_args(argv)
    if args.file is None and args.database_url is None:
        args.database_url = os.environ.get("DATABASE_URL")
        if not args.database_url:
            parser.error("no log given: pass --database-url or --file, or set DATABASE_URL")
    if args.batch_size < 1:
        parser.error("--batch-size must be at least 1")
    if args.interval <= 0 or args.timeout <= 0:
        parser.error("--interval and --timeout must be positive")
    args.allow += os.environ.get(ALLOW_ENV, "").split(",")
    return args


def _build_sink(args: argparse.Namespace) -> Sink:
    allowlist = EgressAllowlist.parse(args.allow)
    if not allowlist.rules:
        raise ValueError(f"the egress allowlist is empty: pass --allow or set ${ALLOW_ENV}")
    context = ssl.create_default_context(cafile=args.ca_file) if args.ca_file else None
    if args.to.startswith(("http://", "https://")):
        return HttpSink(
            args.to,
            allowlist=allowlist,
            token=os.environ.get(TOKEN_ENV) or None,
            batch_format=args.http_format,
            ssl_context=context,
            timeout=args.timeout,
        )
    return SyslogSink(
        args.to,
        allowlist=allowlist,
        hostname=args.hostname,
        app_name=args.app_name,
        facility=args.facility,
        ssl_context=context,
        timeout=args.timeout,
    )


def _print_report(report: ForwardReport, as_json: bool, out: IO[str]) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), sort_keys=True), file=out)
        return
    where = f"cursor at sequence {report.cursor.sequence}" if report.cursor else "log is empty"
    if report.ok:
        print(f"OK: forwarded {report.forwarded} entries; {where}", file=out)
    else:
        print(
            f"FAILED: {report.error}; forwarded {report.forwarded} entries before it; {where}",
            file=out,
        )


def _pass(source: EntrySource, sink: Sink, args: argparse.Namespace) -> ForwardReport:
    cursor = load_state(args.state, fmt=STATE_FORMAT)

    def save(link: ChainLink) -> None:
        save_state(args.state, link, fmt=STATE_FORMAT, stamp="forwarded_at")

    return forward(source, sink, cursor=cursor, batch_size=args.batch_size, on_progress=save)


def _run(source: EntrySource, sink: Sink, args: argparse.Namespace) -> int:
    while True:
        try:
            report = _pass(source, sink, args)
        except SinkError as exc:
            if not args.follow:
                raise
            print(f"error: {exc}; retrying", file=sys.stderr)
        else:
            if not report.ok or not args.follow or report.forwarded:
                _print_report(report, args.json, sys.stdout)
            if not report.ok:
                return 1
            if not args.follow:
                return 0
        time.sleep(args.interval)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the forwarder and return the exit status."""
    args = _parse_args(argv)
    try:
        sink = _build_sink(args)
    except (ValueError, OSError) as exc:  # EgressDenied is an OSError
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        with open_source(args.database_url, args.file, batch_size=args.batch_size) as source:
            return _run(source, sink, args)
    except KeyboardInterrupt:
        return 0
    except (SinkError, EgressDenied, StateError, SourceError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        sink.close()


if __name__ == "__main__":
    sys.exit(main())
