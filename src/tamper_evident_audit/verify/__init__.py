"""Chain verification of a stored audit log, in full or incrementally.

The verifier reads stored entries in sequence order from an :class:`EntrySource`
(the PostgreSQL table, or a JSON Lines export of the read API) and, for every entry:

* checks the stored event is valid and, when stored as text, in canonical form;
* checks the indexed query columns (``actor_id``, ``action``, ...) agree with the
  event, since they are not covered by the hash chain but are what searches use;
* recomputes the event digest and entry hash and checks sequence and back-link
  (:func:`~tamper_evident_audit.chain.verify_chain`).

Incremental runs start from a *trusted link* saved by an earlier successful run (see
:mod:`.state`): that link must still be in the log unchanged, and only entries after it
are verified. A full run verifies from genesis but still checks the trusted link, so a
rewrite of already-verified history is reported either way.

When old entries have been moved to an archive (:mod:`tamper_evident_audit.archive`),
pass the verified archive's head as ``archived``: the log is then verified from that
link instead of genesis, and entries up to it may be absent from the log.

Command line: ``python -m tamper_evident_audit.verify --help``.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..canonical import canonicalize
from ..chain import ChainLink, event_digest, verify_chain
from ..errors import ChainError
from ..schema import AuditEvent

__all__ = [
    "EntrySource",
    "StoredEntry",
    "VerifyReport",
    "check_archived",
    "check_entry",
    "check_trusted",
    "verify_source",
]


@dataclass(frozen=True, slots=True)
class StoredEntry:
    """One stored log entry as read back for verification.

    ``event`` is either the stored canonical JSON text (which must be canonical) or an
    already-parsed event mapping (e.g. from a read API export). ``columns``, if given,
    holds the query columns stored next to the event, to be checked against it.
    """

    link: ChainLink
    event: str | Mapping[str, Any]
    columns: Mapping[str, Any] | None = None


class EntrySource(Protocol):
    """Where the verifier reads entries from."""

    def head_sequence(self) -> int:
        """Sequence number of the newest entry, or 0 if the log is empty."""
        ...

    def entry_at(self, sequence: int) -> StoredEntry | None:
        """The entry with this sequence number, or ``None``."""
        ...

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        """Entries following sequence ``after``, up to and including ``upto``, in order."""
        ...


@dataclass(frozen=True, slots=True)
class VerifyReport:
    """Outcome of one verification run.

    ``checked`` counts the entries verified (the trusted starting entry of an
    incremental run is re-checked but not counted). ``head`` is the last verified link;
    ``error`` is the first problem found, or ``None`` if the log verified.
    ``archived_sequence`` is the last sequence held by an archive, if one was given.
    """

    incremental: bool
    checked: int
    first_sequence: int | None
    head: ChainLink | None
    error: ChainError | None = field(default=None)
    archived_sequence: int | None = None

    @property
    def ok(self) -> bool:
        """Whether the log verified."""
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary, as printed by ``--json``."""
        return {
            "ok": self.ok,
            "mode": "incremental" if self.incremental else "full",
            "checked": self.checked,
            "first_sequence": self.first_sequence,
            "head": self.head.to_dict() if self.head else None,
            "archived_sequence": self.archived_sequence,
            "error": (
                {"sequence": self.error.sequence, "message": self.error.message}
                if self.error
                else None
            ),
        }


def _parse_event(entry: StoredEntry) -> AuditEvent:
    seq = entry.link.sequence
    raw = entry.event
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
        event = AuditEvent.from_dict(data)
    except (ValueError, TypeError) as exc:  # JSON or schema errors
        raise ChainError(seq, f"stored event is not valid: {exc}") from exc
    if isinstance(raw, str) and canonicalize(event.to_dict()).decode("utf-8") != raw:
        raise ChainError(seq, "stored event is not in canonical form")
    return event


def _expected_columns(event: AuditEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "occurred_at": event.occurred_at,
        "actor_type": event.actor.type.value,
        "actor_id": event.actor.id,
        "action": event.action,
        "resource_type": event.resource.type,
        "resource_id": event.resource.id,
        "outcome": event.outcome.value,
        "source": event.context.source,
        "tenant_id": event.context.tenant_id,
    }


def check_entry(entry: StoredEntry) -> AuditEvent:
    """Check one entry's event and query columns; return the parsed event.

    Raises :class:`ChainError` if the event is invalid or not canonical, or if a query
    column disagrees with it. Hashes are checked by :func:`verify_source`.
    """
    event = _parse_event(entry)
    if entry.columns is not None:
        for name, expected in _expected_columns(event).items():
            if name in entry.columns and entry.columns[name] != expected:
                raise ChainError(entry.link.sequence, f"column {name} does not match the event")
    return event


def check_trusted(source: EntrySource, trusted: ChainLink, head_seq: int) -> None:
    """Check that ``trusted`` is still in ``source`` unchanged (log head ``head_seq``).

    Raises :class:`ChainError` if the log was truncated before it, or if the entry at
    its sequence is missing, has a different link, or its event no longer matches.
    """
    seq = trusted.sequence
    if head_seq < seq:
        raise ChainError(
            seq, f"log ends at sequence {head_seq}, but sequence {seq} was verified before"
        )
    anchor = source.entry_at(seq)
    if anchor is None:
        raise ChainError(seq, "previously verified entry is missing")
    if anchor.link != trusted:
        raise ChainError(seq, "link differs from the previously verified link")
    if event_digest(check_entry(anchor)) != trusted.event_digest:
        raise ChainError(seq, "event_digest does not match the event")


def check_archived(source: EntrySource, archived: ChainLink, head_seq: int) -> None:
    """Check the log can continue an archive whose head is ``archived``.

    ``head_seq`` is the log's head. Archived entries may have been removed from the
    log, so the entry at ``archived.sequence`` may be absent; if it is still there it
    must be unchanged. That the next entry links to ``archived`` is checked by
    :func:`verify_source`. Raises :class:`ChainError` if the log ends before the
    archive does or the archive's head differs from the log.
    """
    seq = archived.sequence
    if head_seq < seq:
        raise ChainError(seq, f"log ends at sequence {head_seq}, before the archive's head")
    entry = source.entry_at(seq)
    if entry is None:
        return
    if entry.link != archived:
        raise ChainError(seq, "link differs from the archive's head")
    if event_digest(check_entry(entry)) != archived.event_digest:
        raise ChainError(seq, "event_digest does not match the event")


def verify_source(
    source: EntrySource,
    *,
    trusted: ChainLink | None = None,
    full: bool = False,
    archived: ChainLink | None = None,
) -> VerifyReport:
    """Verify the log in ``source`` and return a report (never raises :class:`ChainError`).

    With ``trusted`` (the head of an earlier successful run) and ``full=False`` only the
    entries after it are verified, once the trusted entry is confirmed unchanged. With
    ``full=True`` every entry is verified from genesis and the trusted entry, if given,
    must match too. Errors reading the source propagate unchanged.

    ``archived`` is the head of an already verified archive holding the log's prefix
    (see :func:`tamper_evident_audit.archive.verify_archive`). A full run then starts
    from it instead of genesis, and entries up to it may be missing from ``source``.
    A ``trusted`` link must then lie after ``archived``; one inside the archive must be
    checked against the archive instead, and :class:`ValueError` is raised.
    """
    if archived is not None and trusted is not None and trusted.sequence <= archived.sequence:
        raise ValueError("trusted link is inside the archive; check it against the archive")
    incremental = trusted is not None and not full
    start = trusted if incremental else archived
    archived_seq = archived.sequence if archived is not None else None
    checked = 0
    first: int | None = None
    last = start

    def checked_entries() -> Iterator[tuple[AuditEvent, ChainLink]]:
        nonlocal checked, first, last
        for entry in source.entries(start.sequence if start else 0, head_seq):
            event = check_entry(entry)
            link = entry.link
            if trusted is not None and link.sequence == trusted.sequence and link != trusted:
                raise ChainError(link.sequence, "link differs from the previously verified link")
            yield event, link
            # verify_chain asks for the next entry only once this one has passed.
            checked += 1
            first = link.sequence if first is None else first
            last = link

    try:
        head_seq = source.head_sequence()
        if archived is not None:
            check_archived(source, archived, head_seq)
        if incremental and trusted is not None:
            check_trusted(source, trusted, head_seq)
        verify_chain(checked_entries(), start=start)
        end = last.sequence if last else 0
        if end != head_seq:
            raise ChainError(end + 1, f"entry missing; log head is sequence {head_seq}")
        if trusted is not None and end < trusted.sequence:
            raise ChainError(
                trusted.sequence,
                f"log ends at sequence {end}, but sequence {trusted.sequence} was verified before",
            )
    except ChainError as exc:
        return VerifyReport(incremental, checked, first, last, exc, archived_seq)
    return VerifyReport(incremental, checked, first, last, None, archived_seq)
