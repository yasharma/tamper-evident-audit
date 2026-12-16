"""A PostgreSQL :class:`~.store.EventStore` on top of the ``audit_events`` table.

The insert relies on the table's trigger to compute the chain link (see
``docs/storage.md``) and on its unique ``event_id`` for idempotency::

    INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING <link>

If no row comes back the event was already stored, so the existing row is read and its
canonical text compared with the new one. Under ``READ COMMITTED`` (the default) that
read sees a concurrent duplicate once it has committed, because the chain trigger
serialises writers.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from starlette.applications import Starlette

from ..chain import ChainLink
from .app import create_app
from .auth import Authenticator
from .store import AppendResult, IdempotencyConflict

if TYPE_CHECKING:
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
