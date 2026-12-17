"""The read side's query model: filters, order and keyset pagination for ``GET /v1/events``.

:func:`parse_query` turns URL query parameters into an :class:`EventQuery`, rejecting
unknown, repeated or malformed parameters with a ``400`` :class:`~.intake.IntakeError`
that lists every problem. Stores answer an :class:`EventQuery` (see :mod:`.store`);
:meth:`EventFilter.matches` is the reference semantics that the SQL store mirrors.

Pagination is by sequence number (keyset), which is stable on an append-only log: new
events never shift existing pages. The ``cursor`` handed to clients is opaque; it
carries the last sequence seen, the order, and a fingerprint of the filters, so a cursor
cannot be replayed against a different query by mistake.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from ..canonical import canonicalize
from ..errors import FieldError
from ..schema import ActorType, Outcome
from .intake import IntakeError

__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "EventFilter",
    "EventQuery",
    "Order",
    "decode_cursor",
    "encode_cursor",
    "parse_query",
]

#: Page size when the client gives no ``limit``.
DEFAULT_LIMIT = 50
#: Largest page a client may ask for.
MAX_LIMIT = 500

_MAX_VALUE_LENGTH = 256
_CURSOR_VERSION = 1
_RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:\d{2})"
)


class Order(StrEnum):
    """Direction of a listing, by sequence number: oldest or newest first."""

    ASC = "asc"
    DESC = "desc"


#: Filters compared for equality with a top-level or nested field of the event.
_TEXT_FIELDS: dict[str, tuple[str, ...]] = {
    "actor_type": ("actor", "type"),
    "actor_id": ("actor", "id"),
    "action": ("action",),
    "resource_type": ("resource", "type"),
    "resource_id": ("resource", "id"),
    "outcome": ("outcome",),
    "source": ("context", "source"),
    "tenant_id": ("context", "tenant_id"),
}
_ENUMS: dict[str, frozenset[str]] = {
    "actor_type": frozenset(ActorType),
    "outcome": frozenset(Outcome),
}


@dataclass(frozen=True, slots=True)
class EventFilter:
    """Conditions an event must meet; ``None`` means "any". All given conditions apply.

    Text filters are exact matches. ``occurred_from`` is inclusive and ``occurred_to``
    exclusive; both must be timezone-aware.
    """

    actor_type: str | None = None
    actor_id: str | None = None
    action: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    outcome: str | None = None
    source: str | None = None
    tenant_id: str | None = None
    occurred_from: datetime | None = None
    occurred_to: datetime | None = None

    def __post_init__(self) -> None:
        for bound in (self.occurred_from, self.occurred_to):
            if bound is not None and bound.utcoffset() is None:
                raise ValueError("occurred_from / occurred_to must be timezone-aware")

    def text_conditions(self) -> Iterable[tuple[str, str]]:
        """``(column, value)`` for every text filter that is set."""
        for name in _TEXT_FIELDS:
            value = getattr(self, name)
            if value is not None:
                yield name, value

    def matches(self, event: Mapping[str, Any]) -> bool:
        """Whether a stored event (as a normalised ``dict``) satisfies this filter."""
        for name, value in self.text_conditions():
            if _lookup(event, _TEXT_FIELDS[name]) != value:
                return False
        if self.occurred_from is None and self.occurred_to is None:
            return True
        occurred = datetime.fromisoformat(event["occurred_at"])
        if self.occurred_from is not None and occurred < self.occurred_from:
            return False
        return self.occurred_to is None or occurred < self.occurred_to

    def fingerprint(self) -> str:
        """A short, stable digest of the filter, bound into cursors."""
        data = {k: _jsonable(v) for k, v in asdict(self).items() if v is not None}
        return hashlib.sha256(canonicalize(data)).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class EventQuery:
    """A page request: which events, in which order, after which sequence, how many."""

    filter: EventFilter = field(default_factory=EventFilter)
    order: Order = Order.ASC
    after: int | None = None
    limit: int = DEFAULT_LIMIT

    def __post_init__(self) -> None:
        if not 1 <= self.limit <= MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {MAX_LIMIT}")
        if self.after is not None and self.after < 0:
            raise ValueError("after must not be negative")

    def is_past_cursor(self, sequence: int) -> bool:
        """Whether ``sequence`` lies beyond the cursor position in this query's order."""
        if self.after is None:
            return True
        return sequence > self.after if self.order is Order.ASC else sequence < self.after


def _lookup(event: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = event
    for key in path:
        if not isinstance(value, Mapping):
            return None
        value = value.get(key)
    return value


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    return value


# ---------------------------------------------------------------------------- cursors


def encode_cursor(query: EventQuery, last_sequence: int) -> str:
    """The cursor for the page after the one ending at ``last_sequence``."""
    data = {
        "v": _CURSOR_VERSION,
        "o": query.order.value,
        "s": last_sequence,
        "f": query.filter.fingerprint(),
    }
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: str, filter_: EventFilter, order: Order) -> int:
    """The sequence a cursor resumes after; :class:`ValueError` if it does not fit."""
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
    except (binascii.Error, ValueError):
        raise ValueError("is not a valid cursor") from None
    if (
        not isinstance(data, dict)
        or data.get("v") != _CURSOR_VERSION
        or not isinstance(data.get("s"), int)
        or isinstance(data.get("s"), bool)
        or data["s"] < 0
    ):
        raise ValueError("is not a valid cursor")
    if data.get("o") != order.value or data.get("f") != filter_.fingerprint():
        raise ValueError("belongs to a query with different filters or order")
    sequence: int = data["s"]
    return sequence


# ------------------------------------------------------------------------- parameters

_FILTER_NAMES = tuple(f.name for f in fields(EventFilter))
_FILTER_PARAMS = frozenset(_FILTER_NAMES)
_PAGE_PARAMS = frozenset({"order", "limit", "cursor"})


def _parse_time(value: str) -> datetime:
    if not _RFC3339.fullmatch(value):
        raise ValueError("must be an RFC 3339 timestamp with a timezone, e.g. 2024-01-31T12:00:00Z")
    try:
        return datetime.fromisoformat(value.upper())
    except ValueError:
        raise ValueError("is not a valid date and time") from None


def _check_text(name: str, value: str) -> str:
    if not value:
        raise ValueError("must not be empty")
    if len(value) > _MAX_VALUE_LENGTH or "\x00" in value:
        raise ValueError(f"must be at most {_MAX_VALUE_LENGTH} characters, without NUL")
    allowed = _ENUMS.get(name)
    if allowed is not None and value not in allowed:
        raise ValueError(f"must be one of: {', '.join(sorted(allowed))}")
    return value


def _parse_limit(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= MAX_LIMIT:
        raise ValueError(f"must be a whole number from 1 to {MAX_LIMIT}")
    return int(value)


def parse_query(params: Iterable[tuple[str, str]]) -> EventQuery:
    """Build an :class:`EventQuery` from URL query parameters (name/value pairs).

    Raises a ``400`` :class:`~.intake.IntakeError` listing every bad parameter.
    """
    errors: list[FieldError] = []
    seen: dict[str, str] = {}
    for name, value in params:
        if name not in _FILTER_PARAMS and name not in _PAGE_PARAMS:
            errors.append(FieldError(name, "is not a known parameter"))
        elif name in seen:
            errors.append(FieldError(name, "must be given at most once"))
        else:
            seen[name] = value

    filters: dict[str, Any] = {}
    for name in _FILTER_NAMES:
        if name not in seen:
            continue
        try:
            if name.startswith("occurred_"):
                filters[name] = _parse_time(seen[name])
            else:
                filters[name] = _check_text(name, seen[name])
        except ValueError as exc:
            errors.append(FieldError(name, str(exc)))

    order = Order.ASC
    if "order" in seen:
        try:
            order = Order(seen["order"])
        except ValueError:
            errors.append(FieldError("order", "must be 'asc' or 'desc'"))
    limit = DEFAULT_LIMIT
    if "limit" in seen:
        try:
            limit = _parse_limit(seen["limit"])
        except ValueError as exc:
            errors.append(FieldError("limit", str(exc)))

    filter_ = EventFilter(**filters)
    after: int | None = None
    if "cursor" in seen and not errors:
        try:
            after = decode_cursor(seen["cursor"], filter_, order)
        except ValueError as exc:
            errors.append(FieldError("cursor", str(exc)))

    if errors:
        raise IntakeError(400, "Invalid query", "the query parameters are not valid", tuple(errors))
    return EventQuery(filter=filter_, order=order, after=after, limit=limit)
