"""Run the audit service: ``python -m tamper_evident_audit.service``.

Apply migrations first (``python -m tamper_evident_audit.migrate``); the service itself
only needs ``INSERT`` and ``SELECT`` on ``audit_events``.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.service",
        description="Serve the audit log's HTTP intake (POST /v1/events).",
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL"),
        help="libpq connection string or URL (default: $DATABASE_URL)",
    )
    parser.add_argument(
        "--host", default="127.0.0.1", help="address to bind (default: %(default)s)"
    )
    parser.add_argument(
        "--port", type=int, default=8080, help="port to bind (default: %(default)s)"
    )
    parser.add_argument("--pool-size", type=int, default=10, help="max database connections")
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("no database given: pass --database-url or set DATABASE_URL")
    if args.pool_size < 1:
        parser.error("--pool-size must be at least 1")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    import uvicorn

    from .postgres import create_postgres_app

    app = create_postgres_app(args.database_url, max_size=args.pool_size)
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
