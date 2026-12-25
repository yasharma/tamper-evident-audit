"""Entry sources for the verifier: the PostgreSQL table and JSON Lines exports."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import IO, TYPE_CHECKING, Any

from ..chain import ChainLink
from . import EntrySource, StoredEntry

if TYPE_CHECKING:
    from psycopg import Connection

__all__ = ["JsonLinesSource", "PostgresSource", "SourceError", "open_source"]

_SELECT = (
    b"SELECT sequence, prev_hash, event_digest, entry_hash, canonical_event, event_id::text, "
    b"occurred_at, actor_type, actor_id, action, resource_type, resource_id, outcome, "
    b"source, tenant_id FROM audit_events "
)
_COLUMN_NAMES = (
    "event_id",
    "occurred_at",
    "actor_type",
    "actor_id",
    "action",
    "resource_type",
    "resource_id",
    "outcome",
    "source",
    "tenant_id",
)
_HEAD = b"SELECT coalesce(max(sequence), 0) FROM audit_events"
_AT = _SELECT + b"WHERE sequence = %s"
_RANGE = _SELECT + b"WHERE sequence > %s AND sequence <= %s ORDER BY sequence LIMIT %s"


class SourceError(ValueError):
    """Raised when the log cannot be read: a bad export file or a database error."""


def _from_row(row: tuple[Any, ...]) -> StoredEntry:
    sequence, prev_hash, digest, entry, canonical, *columns = row
    return StoredEntry(
        ChainLink(int(sequence), prev_hash, digest, entry),
        canonical,
        dict(zip(_COLUMN_NAMES, columns, strict=True)),
    )


class PostgresSource:
    """Reads ``audit_events`` through a psycopg connection, in keyset-paged batches.

    Only ``SELECT`` on the table is needed. Each batch is its own short query, so a
    long verification does not hold one transaction open.
    """

    def __init__(self, conn: Connection[Any], *, batch_size: int = 1000) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self._conn = conn
        self._batch_size = batch_size

    @property
    def connection(self) -> Connection[Any]:
        """The underlying psycopg connection (for tools that need extra queries)."""
        return self._conn

    def head_sequence(self) -> int:
        """Highest stored sequence number (0 for an empty log)."""
        row = self._conn.execute(_HEAD).fetchone()
        return int(row[0]) if row else 0

    def entry_at(self, sequence: int) -> StoredEntry | None:
        """The row with this sequence number, if any."""
        row = self._conn.execute(_AT, (sequence,)).fetchone()
        return _from_row(row) if row else None

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        """Rows with ``after < sequence <= upto`` in sequence order."""
        while after < upto:
            rows = self._conn.execute(_RANGE, (after, upto, self._batch_size)).fetchall()
            if not rows:
                return
            for row in rows:
                yield _from_row(row)
            after = int(rows[-1][0])


def _entry_from_json(doc: Any) -> StoredEntry:
    if not isinstance(doc, Mapping) or not isinstance(doc.get("event"), Mapping):
        raise ValueError("expected an object with an 'event' object")
    sequence = doc.get("sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("'sequence' must be an integer")
    hashes = [doc.get(k) for k in ("prev_hash", "event_digest", "entry_hash")]
    if not all(isinstance(h, str) for h in hashes):
        raise ValueError("'prev_hash', 'event_digest' and 'entry_hash' must be strings")
    return StoredEntry(ChainLink(sequence, *hashes), doc["event"])


class JsonLinesSource:
    """Entries from a JSON Lines file, one read API result object per line.

    Such a file can be built from read API pages, e.g. ``jq -c '.events[]'``, and must
    hold the log from sequence 1 (or from the trusted entry of an incremental run, or
    from just after an archive's head). Entries are yielded in file order, so
    reordering in the file is detected.
    """

    def __init__(self, stream: IO[str]) -> None:
        self._entries: list[StoredEntry] = []
        for number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                self._entries.append(_entry_from_json(json.loads(line)))
            except ValueError as exc:
                raise SourceError(f"line {number}: {exc}") from exc

    def head_sequence(self) -> int:
        """Sequence number of the last entry in the file (0 if empty)."""
        return self._entries[-1].link.sequence if self._entries else 0

    def entry_at(self, sequence: int) -> StoredEntry | None:
        """The first entry in the file with this sequence number, if any."""
        return next((e for e in self._entries if e.link.sequence == sequence), None)

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        """Entries after the first one numbered ``after`` (all, if ``after`` is 0).

        If no entry is numbered ``after`` (an export that starts after an archived
        prefix), entries from the first one numbered higher than ``after``.
        """
        start: int | None = 0
        if after:
            start = next(
                (i + 1 for i, e in enumerate(self._entries) if e.link.sequence == after),
                None,
            )
            if start is None:
                start = next(
                    (i for i, e in enumerate(self._entries) if e.link.sequence > after),
                    len(self._entries),
                )
        yield from self._entries[start:]


@contextmanager
def open_source(
    database_url: str | None, file: str | None, *, batch_size: int = 1000
) -> Iterator[EntrySource]:
    """Open the log to read: a JSON Lines ``file`` (``"-"`` for stdin) or a database.

    The database session is read-only. A missing ``psycopg`` and database errors raised
    while the source is in use are reported as :class:`SourceError`; an unreadable file
    raises :class:`OSError`.
    """
    if file is not None:
        if file == "-":
            yield JsonLinesSource(sys.stdin)
            return
        with open(file, encoding="utf-8") as stream:
            source = JsonLinesSource(stream)
        yield source
        return
    try:
        import psycopg
    except ImportError as exc:
        raise SourceError(
            "psycopg is not installed; install 'tamper-evident-audit[postgres]'"
        ) from exc
    try:
        with psycopg.connect(database_url or "", autocommit=True) as conn:
            conn.execute(b"SET default_transaction_read_only = on")
            yield PostgresSource(conn, batch_size=batch_size)
    except psycopg.Error as exc:
        raise SourceError(f"database error: {exc}") from exc
