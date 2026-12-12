"""Turning a request body into a validated event, independent of any web framework.

:func:`parse_event` is strict about the JSON it accepts, because the stored form must be
unambiguous: duplicate object keys, ``NaN``/``Infinity`` and invalid UTF-8 are rejected
rather than silently resolved. Every failure raises :class:`IntakeError`, which carries
the HTTP status and a list of field problems for the response.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from ..canonical import canonicalize_str
from ..errors import CanonicalJSONError, FieldError, ValidationError
from ..schema import AuditEvent

__all__ = ["MAX_BODY_BYTES", "IntakeError", "ParsedEvent", "parse_event"]

#: Largest accepted request body. ``details`` is capped at 16 KiB by the schema, so this
#: leaves ample room for the other fields and for escaping.
MAX_BODY_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class IntakeError(Exception):
    """A request the service rejects. ``status`` is the HTTP status code to answer with."""

    status: int
    title: str
    detail: str
    errors: tuple[FieldError, ...] = field(default=())

    def __str__(self) -> str:
        return f"{self.status} {self.title}: {self.detail}"


@dataclass(frozen=True, slots=True)
class ParsedEvent:
    """A validated event with the canonical JSON text that will be stored and hashed."""

    event: AuditEvent
    canonical: str

    @property
    def event_id(self) -> str:
        return self.event.event_id


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey(key)
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    """Yield ``(path, text)`` for every key and string value inside ``value``."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            sub = f"{path}.{key}" if path else str(key)
            yield sub, str(key)
            yield from _strings(item, sub)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}[{index}]")


def _bad_request(detail: str) -> IntakeError:
    return IntakeError(400, "Malformed request body", detail)


def parse_event(body: bytes) -> ParsedEvent:
    """Parse and validate one event from a JSON request body.

    Raises :class:`IntakeError` with status 413 if the body is too large, 400 if it is
    not a single well-formed JSON document, and 422 if it does not match the schema.
    """
    if len(body) > MAX_BODY_BYTES:
        raise IntakeError(413, "Request body too large", f"limit is {MAX_BODY_BYTES} bytes")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _bad_request(f"body is not valid UTF-8 (byte {exc.start})") from None
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except _DuplicateKey as exc:
        raise _bad_request(f"duplicate object key {exc.args[0]!r}") from None
    except (ValueError, RecursionError) as exc:
        raise _bad_request(f"body is not valid JSON: {exc}") from None

    try:
        event = AuditEvent.from_dict(data)
    except ValidationError as exc:
        raise IntakeError(
            422, "Invalid audit event", "the event does not match the schema", exc.errors
        ) from None

    normalised = event.to_dict()
    # PostgreSQL text and jsonb cannot hold U+0000; refuse it here with a clear message.
    nul = [
        FieldError(p, "must not contain U+0000") for p, s in _strings(normalised, "") if "\0" in s
    ]
    if nul:
        raise IntakeError(
            422, "Invalid audit event", "the event does not match the schema", tuple(nul)
        )
    try:
        canonical = canonicalize_str(normalised)
    except CanonicalJSONError as exc:  # defensive: validated events always canonicalise
        raise IntakeError(
            422,
            "Invalid audit event",
            "the event cannot be canonicalised",
            (FieldError(exc.path, exc.message),),
        ) from None
    return ParsedEvent(event, canonical)
