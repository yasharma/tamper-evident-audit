"""A PostgreSQL :class:`~.store.EventStore` on top of the ``audit_events`` table.

The insert relies on the table's trigger to compute the chain link (see
``docs/storage.md``) and on its unique ``event_id`` for idempotency::

    INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING <link>

If no row comes back the event was already stored, so the existing row is read and its
canonical text compared with the new one. Under ``READ COMMITTED`` (the default) that
read sees a concurrent duplicate once it has committed, because the chain trigger
serialises writers.

Reads use the query columns the trigger fills in (``actor_type``, ``occurred_at``, ...)
and keyset pagination on ``sequence``; every value is passed as a bound parameter.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from starlette.applications import Starlette

from ..chain import ChainLink
from .app import create_app
from .auth import Authenticator
from .query import EventQuery, Order
from .store import AppendResult, EventPage, IdempotencyConflict, StoredEvent

if TYPE_CHECKING:
    from psycopg import sql
    from psycopg_pool import AsyncConnectionPool

__all__ = ["PostgresEventStore", "create_postgres_app"]

_INSERT = (
    b"INSERT INTO audit_events (canonical_event) VALUES (%s) "
    b"ON CONFLICT (event_id) DO NOTHING "
    b"RETURNING sequence, prev_hash, event_digest, entry_hash"
)
_EXISTING = (
    b"SELECT canonical_event, sequence, prev_hash, event_digest, entry_hash "
    b"FROM audit_events WHERE event_id = %s::uuid"
)
_READ_COLUMNS = (
    "event_id::text, canonical_event, sequence, prev_hash, event_digest, entry_hash, recorded_at"
)
_GET = (
    b"SELECT event_id::text, canonical_event, sequence, prev_hash, event_digest, entry_hash, "
    b"recorded_at FROM audit_events WHERE event_id = %s::uuid"
)


def _stored(row: tuple[Any, ...]) -> StoredEvent:
    event_id, canonical, *link, recorded_at = row
    return StoredEvent(event_id, canonical, ChainLink(*link), recorded_at)


def search_sql(query: EventQuery) -> tuple[sql.Composed, list[Any]]:
    """The ``SELECT`` for one page of ``query`` (one row more than the page, to detect
    whether another page follows) and its parameters."""
    from psycopg import sql

    conditions: list[sql.Composable] = []
    params: list[Any] = []
    for column, value in query.filter.text_conditions():
        conditions.append(sql.SQL("{} = %s").format(sql.Identifier(column)))
        params.append(value)
    if query.filter.occurred_from is not None:
        conditions.append(sql.SQL("occurred_at >= %s"))
        params.append(query.filter.occurred_from)
    if query.filter.occurred_to is not None:
        conditions.append(sql.SQL("occurred_at < %s"))
        params.append(query.filter.occurred_to)
    ascending = query.order is Order.ASC
    if query.after is not None:
        conditions.append(sql.SQL("sequence > %s" if ascending else "sequence < %s"))
        params.append(query.after)
    where = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(conditions) if conditions else sql.SQL("")
    statement = sql.SQL("SELECT {} FROM audit_events{} ORDER BY sequence {} LIMIT %s").format(
        sql.SQL(_READ_COLUMNS), where, sql.SQL("ASC" if ascending else "DESC")
    )
    params.append(query.limit + 1)
    return statement, params


class PostgresEventStore:
    """Stores events through a psycopg :class:`~psycopg_pool.AsyncConnectionPool`.

    The pool's role needs ``INSERT`` and ``SELECT`` on ``audit_events`` and a
    ``search_path`` that finds it.
    """

    def __init__(self, pool: AsyncConnectionPool[Any]) -> None:
        self._pool = pool

    async def append(self, event_id: str, canonical_event: str) -> AppendResult:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(_INSERT, (canonical_event,))
            row = await cursor.fetchone()
            if row is not None:
                return AppendResult(event_id, ChainLink(*row), created=True)
            cursor = await conn.execute(_EXISTING, (event_id,))
            existing = await cursor.fetchone()
        if existing is None:  # pragma: no cover - only if a row vanished despite the triggers
            raise RuntimeError(f"event {event_id} conflicted but cannot be found")
        if existing[0] != canonical_event:
            raise IdempotencyConflict(event_id)
        return AppendResult(event_id, ChainLink(*existing[1:]), created=False)

    async def get(self, event_id: str) -> StoredEvent | None:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(_GET, (event_id,))
            row = await cursor.fetchone()
        return None if row is None else _stored(row)

    async def search(self, query: EventQuery) -> EventPage:
        statement, params = search_sql(query)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(statement, params)
            rows = await cursor.fetchall()
        events = [_stored(row) for row in rows[: query.limit]]
        return EventPage(events, has_more=len(rows) > query.limit)


def create_postgres_app(
    database_url: str,
    *,
    authenticator: Authenticator | None,
    min_size: int = 1,
    max_size: int = 10,
) -> Starlette:
    """The service backed by PostgreSQL; the pool opens and closes with the app.

    ``authenticator`` is passed to :func:`~.app.create_app` (``None``: no authentication).
    """
    from psycopg_pool import AsyncConnectionPool

    pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
        database_url, min_size=min_size, max_size=max_size, open=False
    )

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        await pool.open(wait=True)
        try:
            yield
        finally:
            await pool.close()

    return create_app(PostgresEventStore(pool), authenticator=authenticator, lifespan=lifespan)
