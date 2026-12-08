"""Small, reusable field checks used by the event schema.

Every check has the signature ``check(value, path, errors) -> normalised | None``:
it appends a :class:`FieldError` to ``errors`` and returns ``None`` when the value is
invalid, or returns the normalised value when it is valid. Collecting errors instead of
raising lets the schema report every problem in one go.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from enum import Enum
from typing import Any, TypeVar

from .errors import FieldError

Errors = list[FieldError]
Check = Callable[[Any, str, Errors], Any]
E = TypeVar("E", bound=Enum)

#: Largest integer that survives a round trip through an IEEE 754 double. RFC 8785
#: (canonical JSON, used for hashing) and I-JSON (RFC 7493) both assume this range.
MAX_SAFE_INTEGER = 2**53 - 1

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
)


def join(path: str, key: str) -> str:
    """Return the dotted path of ``key`` inside ``path``."""
    return f"{path}.{key}" if path else key


def is_valid_unicode(text: str) -> bool:
    """Return ``False`` if ``text`` holds lone surrogates (not encodable as UTF-8)."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def text(
    *,
    max_length: int,
    pattern: re.Pattern[str] | None = None,
    allow_control: bool = False,
    hint: str = "",
) -> Check:
    """Build a check for a non-empty string of at most ``max_length`` characters."""

    def check(value: Any, path: str, errors: Errors) -> str | None:
        if not isinstance(value, str):
            errors.append(FieldError(path, "must be a string"))
            return None
        if not value:
            errors.append(FieldError(path, "must not be empty"))
            return None
        if len(value) > max_length:
            errors.append(FieldError(path, f"must be at most {max_length} characters"))
            return None
        if not is_valid_unicode(value):
            errors.append(FieldError(path, "must be valid Unicode (no lone surrogates)"))
            return None
        if not allow_control and _CONTROL_CHARS.search(value):
            errors.append(FieldError(path, "must not contain control characters"))
            return None
        if pattern is not None and not pattern.fullmatch(value):
            errors.append(FieldError(path, f"has an invalid format{hint}"))
            return None
        return value

    return check


def choice(enum: type[E]) -> Check:
    """Build a check that accepts an ``enum`` member or its string value."""
    allowed = ", ".join(repr(m.value) for m in enum)

    def check(value: Any, path: str, errors: Errors) -> E | None:
        if isinstance(value, enum):
            return value
        if isinstance(value, str):
            try:
                return enum(value)
            except ValueError:
                pass
        errors.append(FieldError(path, f"must be one of {allowed}"))
        return None

    return check


def event_id(value: Any, path: str, errors: Errors) -> str | None:
    """Accept a UUID (object or string) and return its canonical lowercase form."""
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str) and len(value) == 36:
        try:
            return str(uuid.UUID(value))
        except ValueError:
            pass
    errors.append(FieldError(path, "must be a UUID in 8-4-4-4-12 hex form"))
    return None


def timestamp(value: Any, path: str, errors: Errors) -> datetime | None:
    """Accept an RFC 3339 string or an aware ``datetime``; return it in UTC.

    Naive datetimes are rejected: an audit timestamp without a zone is ambiguous.
    Precision is limited to microseconds.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            errors.append(FieldError(path, "must include a time zone"))
            return None
        return value.astimezone(UTC)
    if isinstance(value, str) and _RFC3339.fullmatch(value):
        try:
            return datetime.fromisoformat(value).astimezone(UTC)
        except ValueError:
            pass
    errors.append(
        FieldError(path, "must be an RFC 3339 timestamp, e.g. 2024-01-31T12:00:00Z"),
    )
    return None


def format_timestamp(value: datetime) -> str:
    """Render a UTC datetime in the one fixed form used on the wire."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ip_address(value: Any, path: str, errors: Errors) -> str | None:
    """Accept an IPv4 or IPv6 address and return its compressed canonical form."""
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        return str(value)
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    errors.append(FieldError(path, "must be an IPv4 or IPv6 address"))
    return None


def json_object(*, max_depth: int, max_bytes: int) -> Check:
    """Build a check for a JSON object safe to hash with canonical JSON.

    Allowed values are ``None``, ``bool``, ``str``, ``int`` within
    ``±MAX_SAFE_INTEGER``, finite ``float``, ``list`` and ``dict`` with string keys.
    Returns a deep copy, so later changes to the caller's object cannot alter the event.
    """

    def check(value: Any, path: str, errors: Errors) -> dict[str, Any] | None:
        if not isinstance(value, Mapping):
            errors.append(FieldError(path, "must be a JSON object"))
            return None
        before = len(errors)
        copied = _json_value(value, path, errors, depth=1, max_depth=max_depth)
        if len(errors) > before:
            return None
        size = len(json.dumps(copied, ensure_ascii=False, separators=(",", ":")).encode())
        if size > max_bytes:
            errors.append(FieldError(path, f"must be at most {max_bytes} bytes as JSON"))
            return None
        return copied

    return check


def _json_value(value: Any, path: str, errors: Errors, *, depth: int, max_depth: int) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            errors.append(FieldError(path, "integer is outside the safe range ±(2**53 - 1)"))
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            errors.append(FieldError(path, "number must be finite"))
        return value
    if isinstance(value, str):
        if not is_valid_unicode(value):
            errors.append(FieldError(path, "must be valid Unicode (no lone surrogates)"))
        return value
    if isinstance(value, Mapping | list | tuple):
        if depth > max_depth:
            errors.append(FieldError(path, f"nesting is deeper than {max_depth} levels"))
            return None
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str) or not is_valid_unicode(key):
                    errors.append(FieldError(path, f"object key {key!r} must be a string"))
                    continue
                result[key] = _json_value(
                    item, join(path, key), errors, depth=depth + 1, max_depth=max_depth
                )
            return result
        return [
            _json_value(item, f"{path}[{i}]", errors, depth=depth + 1, max_depth=max_depth)
            for i, item in enumerate(value)
        ]
    errors.append(FieldError(path, f"type {type(value).__name__} is not allowed in JSON"))
    return None
