"""SIEM forwarder: copy new log entries to syslog or an HTTP collector.

The forwarder reads entries in sequence order from an
:class:`~tamper_evident_audit.verify.EntrySource`, checks each one exactly as the chain
verifier does, and sends them in batches to a :class:`~.sinks.Sink`. Its position is a
*cursor*: the chain link of the last entry delivered. After every delivered batch the
cursor is saved (see :func:`forward`'s ``on_progress``), so a restart resumes where it
stopped. Delivery is **at least once**: a batch that fails part-way is sent again.

Because the cursor is a chain link, not just a number, the next run also checks that
the already-forwarded history is unchanged. An entry that fails a check is never
forwarded; the entries before it are, and the run reports the problem.

Destinations must be on an :class:`~.allowlist.EgressAllowlist`.

Command line: ``python -m tamper_evident_audit.forward --help``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..chain import ChainLink, verify_chain
from ..errors import ChainError
from ..verify import EntrySource, check_entry, check_trusted
from .allowlist import AllowRule, EgressAllowlist, EgressDenied
from .formats import syslog_message, to_record
from .sinks import HttpSink, Sink, SinkError, SyslogSink

__all__ = [
    "STATE_FORMAT",
    "AllowRule",
    "EgressAllowlist",
    "EgressDenied",
    "ForwardReport",
    "HttpSink",
    "Sink",
    "SinkError",
    "SyslogSink",
    "forward",
    "syslog_message",
    "to_record",
]

#: ``format`` field of the forwarder's cursor file.
STATE_FORMAT = "tamper-evident-audit/forward-state/v1"


@dataclass(frozen=True, slots=True)
class ForwardReport:
    """Outcome of one forwarding pass.

    ``forwarded`` counts the entries delivered in this pass and ``cursor`` is the link
    of the last entry delivered so far (the starting cursor if none were). ``error`` is
    the chain problem that stopped the pass, if any.
    """

    forwarded: int
    cursor: ChainLink | None
    error: ChainError | None = field(default=None)

    @property
    def ok(self) -> bool:
        """Whether the pass ended without finding a chain problem."""
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary, as printed by ``--json``."""
        return {
            "ok": self.ok,
            "forwarded": self.forwarded,
            "cursor": self.cursor.to_dict() if self.cursor else None,
            "error": (
                {"sequence": self.error.sequence, "message": self.error.message}
                if self.error
                else None
            ),
        }


def forward(
    source: EntrySource,
    sink: Sink,
    *,
    cursor: ChainLink | None = None,
    batch_size: int = 100,
    on_progress: Callable[[ChainLink], None] | None = None,
) -> ForwardReport:
    """Forward the entries after ``cursor`` (all, if ``None``) up to the current head.

    Entries are checked (event, canonical form, query columns, chain link) before they
    are sent. After each delivered batch ``on_progress`` is called with the new cursor;
    save it there. A chain problem stops the pass and is returned in the report, after
    the entries before it are delivered. :class:`~.sinks.SinkError`, egress denials
    and source errors propagate; progress already reported stays valid.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    delivered = cursor
    forwarded = 0
    batch: list[dict[str, Any]] = []
    batch_last = cursor

    def flush() -> None:
        nonlocal delivered, forwarded, batch
        if not batch:
            return
        sink.send(batch)
        forwarded += len(batch)
        delivered = batch_last
        batch = []
        if on_progress is not None and delivered is not None:
            on_progress(delivered)

    try:
        head_seq = source.head_sequence()
        if cursor is not None:
            check_trusted(source, cursor, head_seq)
        for entry in source.entries(cursor.sequence if cursor else 0, head_seq):
            event = check_entry(entry)
            verify_chain([(event, entry.link)], start=batch_last)
            batch.append(to_record(entry.link, event))
            batch_last = entry.link
            if len(batch) >= batch_size:
                flush()
        end = batch_last.sequence if batch_last else 0
        if end != head_seq:
            raise ChainError(end + 1, f"entry missing; log head is sequence {head_seq}")
    except ChainError as exc:
        flush()
        return ForwardReport(forwarded, delivered, exc)
    flush()
    return ForwardReport(forwarded, delivered)
