"""Canonical JSON as defined by RFC 8785 (JSON Canonicalization Scheme, "JCS").

Hashing an audit event needs one exact byte sequence per value: the same data must
always serialise to the same bytes, whatever produced it. RFC 8785 fixes this by:

* writing no whitespace;
* sorting object members by their names compared as UTF-16 code units;
* escaping strings minimally, exactly like ECMAScript ``JSON.stringify``;
* writing numbers as IEEE 754 doubles in the ECMAScript ``Number.prototype.toString``
  format (shortest round-trip digits, e.g. ``1e+21``, ``0.000001``, ``1e-7``);
* encoding the result as UTF-8.

Only I-JSON (RFC 7493) data can be canonicalised: integers must lie within
``±(2**53 - 1)`` so they survive conversion to a double, floats must be finite, and
strings must be valid Unicode. Anything else raises :class:`CanonicalJSONError` rather
than silently producing bytes another implementation would not agree with.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from ._checks import MAX_SAFE_INTEGER, is_valid_unicode
from .errors import CanonicalJSONError

__all__ = ["canonicalize", "canonicalize_str"]

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical form of ``value`` as UTF-8 bytes.

    Accepts ``None``, ``bool``, ``int``, ``float``, ``str``, ``list``/``tuple`` and
    mappings with string keys, nested to any depth.
    """
    return canonicalize_str(value).encode("utf-8")


def canonicalize_str(value: Any) -> str:
    """Return the RFC 8785 canonical form of ``value`` as a ``str``."""
    parts: list[str] = []
    _write(value, parts, "")
    return "".join(parts)


def _write(value: Any, out: list[str], path: str) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalJSONError(path, "integer is outside the safe range ±(2**53 - 1)")
        out.append(str(int(value)))
    elif isinstance(value, float):
        out.append(format_number(value, path))
    elif isinstance(value, str):
        out.append(_string(value, path))
    elif isinstance(value, Mapping):
        _write_object(value, out, path)
    elif isinstance(value, list | tuple):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _write(item, out, f"{path}[{i}]")
        out.append("]")
    else:
        raise CanonicalJSONError(path, f"type {type(value).__name__} is not allowed in JSON")


def _write_object(value: Mapping[Any, Any], out: list[str], path: str) -> None:
    for key in value:
        if not isinstance(key, str):
            raise CanonicalJSONError(path, f"object key {key!r} must be a string")
    out.append("{")
    for i, key in enumerate(sorted(value, key=_utf16_sort_key)):
        if i:
            out.append(",")
        child = f"{path}.{key}" if path else key
        out.append(_string(key, child))
        out.append(":")
        _write(value[key], out, child)
    out.append("}")


def _utf16_sort_key(key: str) -> bytes:
    """Sort key ordering strings by UTF-16 code units, as RFC 8785 section 3.2.3 requires.

    Big-endian UTF-16 bytes compare exactly like the sequence of 16-bit code units.
    This differs from Python's default code point order for characters outside the
    Basic Multilingual Plane (encoded as surrogates 0xD800-0xDFFF), which sort *before*
    code points such as U+E000-U+FFFF.
    """
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError:
        # Lone surrogate; _string() reports it with a proper path when the key is written.
        return key.encode("utf-16-be", "surrogatepass")


def _string(value: str, path: str) -> str:
    """Serialise a string the way ECMAScript ``JSON.stringify`` does."""
    if not is_valid_unicode(value):
        raise CanonicalJSONError(path, "string must be valid Unicode (no lone surrogates)")
    chars = ['"']
    for ch in value:
        escaped = _ESCAPES.get(ch)
        if escaped is not None:
            chars.append(escaped)
        elif ch < " ":
            chars.append(f"\\u{ord(ch):04x}")
        else:
            chars.append(ch)
    chars.append('"')
    return "".join(chars)


def format_number(value: float, path: str = "") -> str:
    """Format a finite double like ECMAScript ``Number.prototype.toString``.

    Python's ``repr`` already yields the shortest digit string that round-trips to the
    same double; this only rearranges those digits into ECMAScript's layout
    (ECMA-262, section "Number::toString").
    """
    if not math.isfinite(value):
        raise CanonicalJSONError(path, "number must be finite (no NaN or Infinity)")
    if value == 0:
        return "0"  # covers -0.0 as well
    sign = "-" if value < 0 else ""
    digits, n = _shortest_digits(abs(value))
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * -n}{digits}"
    else:
        exponent = n - 1
        mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        body = f"{mantissa}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"
    return sign + body


def _shortest_digits(value: float) -> tuple[str, int]:
    """Return ``(digits, n)`` with ``value == 0.<digits> * 10**n`` and no trailing zeros.

    ``digits`` is the shortest decimal string that round-trips to ``value``.
    """
    _, digit_tuple, exponent = Decimal(repr(value)).as_tuple()
    assert isinstance(exponent, int)  # noqa: S101 - finite input, never 'n'/'N'/'F'
    digits = "".join(map(str, digit_tuple)).lstrip("0")
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    return stripped, exponent + len(stripped)
