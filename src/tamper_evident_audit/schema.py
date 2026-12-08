"""The audit event schema: who did what, to which resource, with what outcome.

An :class:`AuditEvent` is an immutable, validated value. Build one either directly::

    AuditEvent(
        event_id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        actor=Actor(type=ActorType.USER, id="u-123"),
        action="document.delete",
        resource=Resource(type="document", id="doc-42"),
        outcome=Outcome.SUCCESS,
        context=Context(source="billing-api"),
    )

or from JSON-like data with :meth:`AuditEvent.from_dict`. Both paths run the same
validation and raise :class:`~tamper_evident_audit.errors.ValidationError` listing every
problem. :meth:`AuditEvent.to_dict` returns a JSON-safe ``dict`` in one fixed,
normalised form (lowercase UUID, UTC timestamp with microseconds, canonical IP), which is
what later gets canonicalised and hashed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, NamedTuple, Self

from . import _checks as checks
from .errors import FieldError, ValidationError

#: Version of the event schema produced by :meth:`AuditEvent.to_dict`.
SCHEMA_VERSION = 1

#: Upper bounds that keep a single event small and cheap to hash and store.
MAX_DETAILS_BYTES = 16 * 1024
MAX_DETAILS_DEPTH = 8

_TOKEN = re.compile(r"[a-z][a-z0-9_.-]*")
_ACTION = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")

_token = checks.text(
    max_length=64, pattern=_TOKEN, hint=" (lowercase letters, digits, '_', '.', '-')"
)
_identifier = checks.text(max_length=256)
_label = checks.text(max_length=256)


class ActorType(StrEnum):
    """What kind of party performed the action."""

    USER = "user"
    SERVICE = "service"
    SYSTEM = "system"
    ANONYMOUS = "anonymous"


class Outcome(StrEnum):
    """How the action ended."""

    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    UNKNOWN = "unknown"


class _Field(NamedTuple):
    check: checks.Check
    required: bool = True


def _nested(cls: type[_Record]) -> checks.Check:
    """Check that accepts an instance of ``cls`` or a mapping to parse into one."""

    def check(value: Any, path: str, errors: checks.Errors) -> _Record | None:
        if isinstance(value, cls):
            return value
        return cls._parse(value, path, errors)

    return check


def _dump(value: Any) -> Any:
    if isinstance(value, _Record):
        return value.to_dict()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return checks.format_timestamp(value)
    if isinstance(value, dict):
        return {k: _dump(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_dump(v) for v in value]
    return value


class _Record:
    """Shared validation and (de)serialisation for the schema dataclasses.

    Subclasses declare ``_fields``: one :class:`_Field` per dataclass attribute, in
    order. Optional fields left as ``None`` are omitted from :meth:`to_dict`.
    """

    __slots__ = ()
    _fields: dict[str, _Field]

    def __post_init__(self) -> None:
        errors: checks.Errors = []
        for name, spec in self._fields.items():
            value = getattr(self, name)
            if value is None and not spec.required:
                continue
            if value is None:
                errors.append(FieldError(name, "is required"))
                continue
            normalised = spec.check(value, name, errors)
            if normalised is not None:
                object.__setattr__(self, name, normalised)
        if errors:
            raise ValidationError(errors)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Validate JSON-like ``data`` and build an instance from it."""
        errors: checks.Errors = []
        result = cls._parse(data, "", errors)
        if errors or result is None:
            raise ValidationError(errors or [FieldError("", "is invalid")])
        return result

    @classmethod
    def _parse(cls, data: Any, path: str, errors: checks.Errors) -> Self | None:
        if not isinstance(data, Mapping):
            errors.append(FieldError(path, "must be an object"))
            return None
        before = len(errors)
        for key in data:
            if key not in cls._fields:
                errors.append(FieldError(checks.join(path, str(key)), "is not a known field"))
        values: dict[str, Any] = {}
        for name, spec in cls._fields.items():
            sub = checks.join(path, name)
            value = data.get(name)
            if value is None:
                if spec.required:
                    errors.append(FieldError(sub, "is required"))
                continue
            values[name] = spec.check(value, sub, errors)
        if len(errors) > before:
            return None
        return cls(**values)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe ``dict`` in normalised form."""
        out: dict[str, Any] = {}
        for name in self._fields:
            value = getattr(self, name)
            if value is not None:
                out[name] = _dump(value)
        return out


@dataclass(frozen=True, slots=True)
class Actor(_Record):
    """The party that performed the action.

    ``id`` is a stable identifier (user id, service account, client id), never a
    secret. ``name`` is an optional human-readable label.
    """

    type: ActorType
    id: str
    name: str | None = None


Actor._fields = {
    "type": _Field(checks.choice(ActorType)),
    "id": _Field(_identifier),
    "name": _Field(_label, required=False),
}


@dataclass(frozen=True, slots=True)
class Resource(_Record):
    """The thing the action was performed on, e.g. ``type="document", id="doc-42"``."""

    type: str
    id: str
    name: str | None = None


Resource._fields = {
    "type": _Field(_token),
    "id": _Field(_identifier),
    "name": _Field(_label, required=False),
}


@dataclass(frozen=True, slots=True)
class Context(_Record):
    """Where and how the action happened.

    ``source`` names the emitting service and is required; the rest is optional.
    """

    source: str
    request_id: str | None = None
    trace_id: str | None = None
    tenant_id: str | None = None
    client_ip: str | None = None
    user_agent: str | None = None


Context._fields = {
    "source": _Field(_token),
    "request_id": _Field(_identifier, required=False),
    "trace_id": _Field(_identifier, required=False),
    "tenant_id": _Field(_identifier, required=False),
    "client_ip": _Field(checks.ip_address, required=False),
    "user_agent": _Field(checks.text(max_length=512), required=False),
}


def _schema_version(value: Any, path: str, errors: checks.Errors) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value == SCHEMA_VERSION:
        return value
    errors.append(FieldError(path, f"must be {SCHEMA_VERSION}"))
    return None


@dataclass(frozen=True, slots=True)
class AuditEvent(_Record):
    """One audit event.

    ``event_id`` is chosen by the sender (a UUID) and lets the service drop
    duplicates when a delivery is retried. ``action`` is a lowercase dotted name such
    as ``"user.login"`` or ``"invoice.approve"``. ``details`` holds any extra JSON data
    (bounded in size and depth).
    """

    event_id: str
    occurred_at: datetime
    actor: Actor
    action: str
    resource: Resource
    outcome: Outcome
    context: Context
    details: dict[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION


AuditEvent._fields = {
    "event_id": _Field(checks.event_id),
    "occurred_at": _Field(checks.timestamp),
    "actor": _Field(_nested(Actor)),
    "action": _Field(
        checks.text(
            max_length=128,
            pattern=_ACTION,
            hint=" (lowercase dotted name such as 'user.login')",
        )
    ),
    "resource": _Field(_nested(Resource)),
    "outcome": _Field(checks.choice(Outcome)),
    "context": _Field(_nested(Context)),
    "details": _Field(
        checks.json_object(max_depth=MAX_DETAILS_DEPTH, max_bytes=MAX_DETAILS_BYTES),
        required=False,
    ),
    "schema_version": _Field(_schema_version, required=False),
}
