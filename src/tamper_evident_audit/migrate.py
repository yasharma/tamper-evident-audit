"""PostgreSQL schema migrations.

Migrations are plain SQL files shipped inside the package, named
``NNNN_description.sql`` and applied in version order. Each applied migration is
recorded in ``audit_schema_migrations`` with a SHA-256 checksum of its text, so an edited
migration is detected instead of silently skipped.

All pending migrations run in a single transaction under an advisory lock, so two
processes migrating at once cannot interleave and a failure leaves nothing half-applied.

Run from the command line (needs the ``postgres`` extra for :mod:`psycopg`)::

    python -m tamper_evident_audit.migrate --database-url postgresql://...
    python -m tamper_evident_audit.migrate --status

or call :func:`apply_migrations` with an open psycopg connection.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import TYPE_CHECKING, Any

from .errors import MigrationError

if TYPE_CHECKING:
    from psycopg import Connection

__all__ = [
    "MIGRATIONS_TABLE",
    "Migration",
    "apply_migrations",
    "load_migrations",
    "main",
    "migration_status",
]

#: Table that records applied migrations.
MIGRATIONS_TABLE = "audit_schema_migrations"

#: Advisory lock key held while migrating (an arbitrary constant: ASCII "teaudit1").
_LOCK_KEY = 0x7465617564697431

_FILENAME = re.compile(r"(?P<version>\d{4})_(?P<name>[a-z0-9_]+)\.sql")


@dataclass(frozen=True, slots=True)
class Migration:
    """One SQL migration file."""

    version: int
    name: str
    sql: str

    @property
    def checksum(self) -> str:
        """Hex SHA-256 of the migration's UTF-8 text."""
        return hashlib.sha256(self.sql.encode("utf-8")).hexdigest()


def load_migrations(directory: Traversable | None = None) -> list[Migration]:
    """Read migrations from ``directory`` (default: the packaged ``sql/`` folder).

    Raises :class:`MigrationError` for a ``.sql`` file with a bad name, or if versions do
    not run 1, 2, 3, ... without gaps or duplicates.
    """
    root = directory if directory is not None else files(__package__).joinpath("sql")
    migrations: list[Migration] = []
    for entry in root.iterdir():
        if not entry.name.endswith(".sql"):
            continue
        match = _FILENAME.fullmatch(entry.name)
        if match is None:
            raise MigrationError(f"bad migration file name {entry.name!r}")
        migrations.append(
            Migration(int(match["version"]), match["name"], entry.read_text(encoding="utf-8"))
        )
    migrations.sort(key=lambda m: m.version)
    for expected, migration in enumerate(migrations, start=1):
        if migration.version != expected:
            raise MigrationError(
                f"migration versions must run 1, 2, 3, ...; "
                f"expected {expected:04d}, found {migration.version:04d}"
            )
    return migrations


def _ensure_table(conn: Connection[Any]) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_schema_migrations (
            version    integer     PRIMARY KEY,
            name       text        NOT NULL,
            checksum   text        NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )


def _applied(conn: Connection[Any]) -> dict[int, tuple[str, str]]:
    rows = conn.execute("SELECT version, name, checksum FROM audit_schema_migrations").fetchall()
    return {int(row[0]): (str(row[1]), str(row[2])) for row in rows}


def _check_history(applied: dict[int, tuple[str, str]], known: Sequence[Migration]) -> None:
    by_version = {m.version: m for m in known}
    for version, (name, checksum) in sorted(applied.items()):
        migration = by_version.get(version)
        if migration is None:
            raise MigrationError(
                f"database has migration {version:04d}_{name}, which this version "
                "of the package does not know (is the package older than the database?)"
            )
        if migration.checksum != checksum:
            raise MigrationError(
                f"migration {version:04d}_{migration.name} was changed after it was applied"
            )


def apply_migrations(
    conn: Connection[Any], migrations: Sequence[Migration] | None = None
) -> list[Migration]:
    """Apply every pending migration and return the ones applied (in order).

    Runs in one transaction. Raises :class:`MigrationError` if the database's history
    does not match the known migrations; database errors propagate unchanged.
    """
    known = list(migrations) if migrations is not None else load_migrations()
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_KEY,))
        _ensure_table(conn)
        applied = _applied(conn)
        _check_history(applied, known)
        pending = [m for m in known if m.version not in applied]
        for migration in pending:
            conn.execute(migration.sql.encode("utf-8"))
            conn.execute(
                "INSERT INTO audit_schema_migrations (version, name, checksum) VALUES (%s, %s, %s)",
                (migration.version, migration.name, migration.checksum),
            )
    return pending


def migration_status(
    conn: Connection[Any], migrations: Sequence[Migration] | None = None
) -> list[tuple[Migration, bool]]:
    """Return ``(migration, applied)`` for every known migration, without changing anything.

    Raises :class:`MigrationError` if the database's history does not match.
    """
    known = list(migrations) if migrations is not None else load_migrations()
    exists = conn.execute("SELECT to_regclass(%s) IS NOT NULL", (MIGRATIONS_TABLE,)).fetchone()
    applied = _applied(conn) if exists and exists[0] else {}
    _check_history(applied, known)
    return [(m, m.version in applied) for m in known]


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.migrate",
        description="Apply the audit log's PostgreSQL migrations.",
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL"),
        help="libpq connection string or URL (default: $DATABASE_URL)",
    )
    parser.add_argument(
        "--status", action="store_true", help="list migrations and whether each is applied"
    )
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("no database given: pass --database-url or set DATABASE_URL")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    try:
        import psycopg
    except ImportError:
        print(
            "psycopg is not installed; install 'tamper-evident-audit[postgres]'",
            file=sys.stderr,
        )
        return 2
    try:
        with psycopg.connect(args.database_url) as conn:
            if args.status:
                for migration, applied in migration_status(conn):
                    mark = "applied" if applied else "pending"
                    print(f"{migration.version:04d}_{migration.name}  {mark}")
                return 0
            done = apply_migrations(conn)
    except MigrationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if done:
        for migration in done:
            print(f"applied {migration.version:04d}_{migration.name}")
    else:
        print("database is up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
