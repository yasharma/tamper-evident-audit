"""Where the service puts events: the :class:`EventStore` interface and an in-memory store.

Idempotency rule shared by every store: an ``event_id`` is stored at most once.

* A new ``event_id`` is appended to the chain (``created=True``).
* The same ``event_id`` with byte-identical canonical JSON is a retried delivery: the
  existing link is returned and the chain is unchanged (``created=False``).
* The same ``event_id`` with different content is a client bug or an attack, and raises
  :class:`IdempotencyConflict`; nothing is stored.

Reading: :meth:`EventStore.get` fetches one event by id and :meth:`EventStore.search`
returns one page of an :class:`~.query.EventQuery`, ordered by sequence number.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from ..chain import EVENT_TAG, GENESIS_HASH, ChainLink
from .query import EventQuery, Order

__all__ = [
    "AppendResult",
    "EventPage",
    "EventStore",
    "IdempotencyConflict",
    "MemoryEventStore",
    "StoredEvent",
    "format_timestamp",
]


@dataclass(frozen=True, slots=True)
class AppendResult:
    """Outcome of :meth:`EventStore.append`: the event's chain link and whether it is new."""

    event_id: str
    link: ChainLink
    created: bool


@dataclass(frozen=True, slots=True)
class StoredEvent:
    """An event as recorded: its canonical text, chain link and storage time."""

    event_id: str
    canonical_event: str
    link: ChainLink
    recorded_at: datetime

    def to_dict(self) -> dict[str, Any]:
        """The JSON form served by the read API.

        ``event`` is the parsed canonical text; re-canonicalising it (RFC 8785) gives back
        the exact bytes behind ``event_digest``, so a reader can check the link.
        """
        return {
            "event": json.loads(self.canonical_event),
            **self.link.to_dict(),
            "recorded_at": format_timestamp(self.recorded_at),
        }


@dataclass(frozen=True, slots=True)
class EventPage:
    """One page of search results; ``has_more`` says whether another page follows."""

    events: list[StoredEvent]
    has_more: bool


def format_timestamp(value: datetime) -> str:
    """UTC with microseconds and a ``Z`` suffix, the form used for event timestamps."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class IdempotencyConflict(Exception):
    """An event with this ``event_id`` is already stored with different content."""

    def __init__(self, event_id: str) -> None:
        self.event_id = event_id
        super().__init__(f"event {event_id} already exists with different content")


class EventStore(Protocol):
    """Append-only storage for canonical events."""

    async def append(self, event_id: str, canonical_event: str) -> AppendResult:
        """Store ``canonical_event`` (RFC 8785 text of a validated event) once.

        ``event_id`` is the event's normalised (lowercase) UUID. Raises
        :class:`IdempotencyConflict` as described in the module docstring.
        """
        ...

    async def get(self, event_id: str) -> StoredEvent | None:
        """The event with this normalised (lowercase) ``event_id``, or ``None``."""
        ...

    async def search(self, query: EventQuery) -> EventPage:
        """Up to ``query.limit`` matching events past the cursor, in ``query.order``."""
        ...


class MemoryEventStore:
    """A process-local store for tests, demos and development. Not durable.

    Links are computed from the canonical text exactly as the PostgreSQL trigger does.
    Searches scan every event, which is fine at the sizes this store is meant for.
    """

    def __init__(self) -> None:
        self._head: ChainLink | None = None
        self._by_id: dict[str, StoredEvent] = {}
        self._entries: list[tuple[StoredEvent, dict[str, Any]]] = []
        self._lock = asyncio.Lock()

    async def append(self, event_id: str, canonical_event: str) -> AppendResult:
        async with self._lock:
            existing = self._by_id.get(event_id)
            if existing is not None:
                if existing.canonical_event != canonical_event:
                    raise IdempotencyConflict(event_id)
                return AppendResult(event_id, existing.link, created=False)
            if self._head is None:
                sequence, prev = 1, GENESIS_HASH
            else:
                sequence, prev = self._head.sequence + 1, self._head.entry_hash
            digest = hashlib.sha256(EVENT_TAG + canonical_event.encode("utf-8")).hexdigest()
            link = ChainLink.create(sequence, prev, digest)
            self._head = link
            stored = StoredEvent(event_id, canonical_event, link, datetime.now(UTC))
            self._by_id[event_id] = stored
            self._entries.append((stored, json.loads(canonical_event)))
            return AppendResult(event_id, link, created=True)

    async def get(self, event_id: str) -> StoredEvent | None:
        return self._by_id.get(event_id)

    async def search(self, query: EventQuery) -> EventPage:
        entries = self._entries if query.order is Order.ASC else reversed(self._entries)
        found: list[StoredEvent] = []
        for stored, event in entries:
            if query.is_past_cursor(stored.link.sequence) and query.filter.matches(event):
                if len(found) == query.limit:
                    return EventPage(found, has_more=True)
                found.append(stored)
        return EventPage(found, has_more=False)

    @property
    def entries(self) -> list[tuple[str, ChainLink]]:
        """Every stored ``(canonical_event, link)`` in chain order (a copy)."""
        return [(stored.canonical_event, stored.link) for stored, _ in self._entries]
