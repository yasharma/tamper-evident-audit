"""Hash chain: an event digest per event and a chain link that ties it to the one before.

Two SHA-256 hashes are defined, each over a domain tag followed by RFC 8785 canonical
JSON, so a hash of one kind can never be mistaken for the other:

* **event digest** = ``SHA-256(EVENT_TAG || JCS(event.to_dict()))``
  fingerprints exactly one normalised event.
* **entry hash** = ``SHA-256(LINK_TAG || JCS({"event_digest", "prev_hash", "sequence"}))``
  binds the event digest to its position (``sequence``, starting at 1) and to the
  entry hash of the previous link (``prev_hash``; :data:`GENESIS_HASH` for the first).

Changing, removing, inserting or reordering any event changes every entry hash after
it, so publishing (or signing) the latest entry hash commits to the entire history.
All hashes are written as 64 lowercase hex characters.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .canonical import canonicalize
from .errors import ChainError
from .schema import AuditEvent

__all__ = [
    "EVENT_TAG",
    "GENESIS_HASH",
    "LINK_TAG",
    "ChainLink",
    "HashChain",
    "entry_hash",
    "event_digest",
    "verify_chain",
]

#: Domain-separation prefix for event digests.
EVENT_TAG = b"tamper-evident-audit:event:v1\n"
#: Domain-separation prefix for chain link (entry) hashes.
LINK_TAG = b"tamper-evident-audit:link:v1\n"
#: ``prev_hash`` of the first link in a chain.
GENESIS_HASH = "0" * 64

_HEX64 = re.compile(r"[0-9a-f]{64}")


def event_digest(event: AuditEvent | Mapping[str, Any]) -> str:
    """Return the hex SHA-256 event digest of ``event``.

    A mapping is validated and normalised through :meth:`AuditEvent.from_dict` first,
    so equivalent inputs (e.g. different time zones for the same instant) agree.
    """
    if not isinstance(event, AuditEvent):
        event = AuditEvent.from_dict(event)
    return hashlib.sha256(EVENT_TAG + canonicalize(event.to_dict())).hexdigest()


def entry_hash(sequence: int, prev_hash: str, event_digest: str) -> str:
    """Return the hex SHA-256 entry hash of one chain link."""
    _check_sequence(sequence)
    _check_hex("prev_hash", prev_hash)
    _check_hex("event_digest", event_digest)
    body = {"event_digest": event_digest, "prev_hash": prev_hash, "sequence": sequence}
    return hashlib.sha256(LINK_TAG + canonicalize(body)).hexdigest()


@dataclass(frozen=True, slots=True)
class ChainLink:
    """One position in the chain. ``entry_hash`` is derived from the other three."""

    sequence: int
    prev_hash: str
    event_digest: str
    entry_hash: str

    @classmethod
    def create(cls, sequence: int, prev_hash: str, event_digest: str) -> ChainLink:
        """Build a link, computing its entry hash."""
        return cls(sequence, prev_hash, event_digest, entry_hash(sequence, prev_hash, event_digest))

    def to_dict(self) -> dict[str, Any]:
        """Return the link as a JSON-safe ``dict``."""
        return {
            "sequence": self.sequence,
            "prev_hash": self.prev_hash,
            "event_digest": self.event_digest,
            "entry_hash": self.entry_hash,
        }


class HashChain:
    """An in-memory chain builder; storage-backed chains follow the same rules.

    Pass ``head`` (the last link of an existing chain) to continue it.
    """

    def __init__(self, head: ChainLink | None = None) -> None:
        self._head = head

    @property
    def head(self) -> ChainLink | None:
        """The most recent link, or ``None`` for an empty chain."""
        return self._head

    def append(self, event: AuditEvent | Mapping[str, Any]) -> ChainLink:
        """Add ``event`` to the chain and return its new link."""
        if self._head is None:
            sequence, prev = 1, GENESIS_HASH
        else:
            sequence, prev = self._head.sequence + 1, self._head.entry_hash
        link = ChainLink.create(sequence, prev, event_digest(event))
        self._head = link
        return link


def verify_chain(
    entries: Iterable[tuple[AuditEvent | Mapping[str, Any], ChainLink]],
    *,
    start: ChainLink | None = None,
) -> ChainLink | None:
    """Check that ``entries`` form an unbroken chain and return the last link.

    Each entry is an ``(event, link)`` pair in sequence order. Verification recomputes
    every event digest and entry hash and checks sequence numbers and back-links. To
    verify a segment rather than a whole chain, pass the trusted link just before it as
    ``start``. Raises :class:`ChainError` at the first problem found.
    """
    expected_seq = 1 if start is None else start.sequence + 1
    expected_prev = GENESIS_HASH if start is None else start.entry_hash
    last = start
    for event, link in entries:
        seq = link.sequence
        if seq != expected_seq:
            raise ChainError(seq, f"expected sequence {expected_seq}")
        if link.prev_hash != expected_prev:
            raise ChainError(seq, "prev_hash does not match the previous entry hash")
        try:
            digest = event_digest(event)
        except ValueError as exc:
            raise ChainError(seq, f"event is not valid: {exc}") from exc
        if link.event_digest != digest:
            raise ChainError(seq, "event_digest does not match the event")
        if link.entry_hash != entry_hash(seq, link.prev_hash, link.event_digest):
            raise ChainError(seq, "entry_hash does not match the link")
        expected_seq, expected_prev, last = seq + 1, link.entry_hash, link
    return last


def _check_sequence(sequence: int) -> None:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be a positive integer")
    if sequence > 2**53 - 1:
        raise ValueError("sequence must be at most 2**53 - 1")


def _check_hex(name: str, value: str) -> None:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{name} must be 64 lowercase hex characters")
