"""Where the service puts events: the :class:`EventStore` interface and an in-memory store.

Idempotency rule shared by every store: an ``event_id`` is stored at most once.

* A new ``event_id`` is appended to the chain (``created=True``).
* The same ``event_id`` with byte-identical canonical JSON is a retried delivery: the
  existing link is returned and the chain is unchanged (``created=False``).
* The same ``event_id`` with different content is a client bug or an attack, and raises
  :class:`IdempotencyConflict`; nothing is stored.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from typing import Protocol

from ..chain import EVENT_TAG, GENESIS_HASH, ChainLink

__all__ = ["AppendResult", "EventStore", "IdempotencyConflict", "MemoryEventStore"]


@dataclass(frozen=True, slots=True)
class AppendResult:
    """Outcome of :meth:`EventStore.append`: the event's chain link and whether it is new."""

    event_id: str
    link: ChainLink
    created: bool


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


class MemoryEventStore:
    """A process-local store for tests, demos and development. Not durable.

    Links are computed from the canonical text exactly as the PostgreSQL trigger does.
    """

    def __init__(self) -> None:
        self._head: ChainLink | None = None
        self._by_id: dict[str, tuple[str, ChainLink]] = {}
        self._entries: list[tuple[str, ChainLink]] = []
        self._lock = asyncio.Lock()

    async def append(self, event_id: str, canonical_event: str) -> AppendResult:
        async with self._lock:
            existing = self._by_id.get(event_id)
            if existing is not None:
                stored, link = existing
                if stored != canonical_event:
                    raise IdempotencyConflict(event_id)
                return AppendResult(event_id, link, created=False)
            if self._head is None:
                sequence, prev = 1, GENESIS_HASH
            else:
                sequence, prev = self._head.sequence + 1, self._head.entry_hash
            digest = hashlib.sha256(EVENT_TAG + canonical_event.encode("utf-8")).hexdigest()
            link = ChainLink.create(sequence, prev, digest)
            self._head = link
            self._by_id[event_id] = (canonical_event, link)
            self._entries.append((canonical_event, link))
            return AppendResult(event_id, link, created=True)

    @property
    def entries(self) -> list[tuple[str, ChainLink]]:
        """Every stored ``(canonical_event, link)`` in chain order (a copy)."""
        return list(self._entries)
