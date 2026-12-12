"""Tests for request-body parsing in the audit service."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tamper_evident_audit import AuditEvent, canonicalize_str
from tamper_evident_audit.service.intake import MAX_BODY_BYTES, IntakeError, parse_event

EVENT: dict[str, Any] = {
    "event_id": "0B6C3A2E-5F1D-4C7A-9E8B-2D4F6A8C0E1F",
    "occurred_at": "2024-01-31T13:00:00+01:00",
    "actor": {"type": "user", "id": "u-123"},
    "action": "document.delete",
    "resource": {"type": "document", "id": "doc-42"},
    "outcome": "success",
    "context": {"source": "files-api"},
    "details": {"reason": "cleanup", "count": 2},
}


def body(value: Any) -> bytes:
    return json.dumps(value).encode()


def raises(raw: bytes) -> IntakeError:
    with pytest.raises(IntakeError) as info:
        parse_event(raw)
    return info.value


def test_valid_event_is_normalised_and_canonical() -> None:
    parsed = parse_event(body(EVENT))
    assert parsed.event_id == "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f"
    assert parsed.canonical == canonicalize_str(AuditEvent.from_dict(EVENT).to_dict())
    assert '"occurred_at":"2024-01-31T12:00:00.000000Z"' in parsed.canonical


def test_same_event_in_different_spelling_gives_same_canonical_form() -> None:
    respelled = json.dumps(EVENT, indent=2, sort_keys=True).encode()
    assert parse_event(respelled).canonical == parse_event(body(EVENT)).canonical


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        (b"", "not valid JSON"),
        (b"{", "not valid JSON"),
        (b'{"a": 1} {"b": 2}', "not valid JSON"),
        (b'{"a": NaN}', "not valid JSON"),
        (b'{"a": Infinity}', "not valid JSON"),
        (b"\xff\xfe", "not valid UTF-8"),
        (b'{"a": 1, "a": 2}', "duplicate object key 'a'"),
    ],
)
def test_malformed_bodies_are_400(raw: bytes, fragment: str) -> None:
    error = raises(raw)
    assert error.status == 400
    assert fragment in error.detail


def test_nested_duplicate_key_is_rejected() -> None:
    raw = b'{"actor": {"type": "user", "id": "a", "id": "b"}}'
    assert "duplicate object key 'id'" in raises(raw).detail


def test_deeply_nested_json_is_400_not_a_crash() -> None:
    raw = b'{"details": ' + b"[" * 20_000 + b"]" * 20_000 + b"}"
    assert len(raw) <= MAX_BODY_BYTES
    assert raises(raw).status in (400, 422)


def test_oversized_body_is_413() -> None:
    assert raises(b" " * (MAX_BODY_BYTES + 1)).status == 413


def test_schema_violations_are_422_with_every_problem() -> None:
    data = dict(EVENT, action="Not An Action", outcome="maybe", extra=1)
    error = raises(body(data))
    assert error.status == 422
    assert {e.path for e in error.errors} == {"action", "outcome", "extra"}


def test_non_object_body_is_422() -> None:
    error = raises(b"[1, 2]")
    assert error.status == 422
    assert error.errors[0].path == ""


@pytest.mark.parametrize(
    ("details", "path"),
    [
        ({"note": "a\u0000b"}, "details.note"),
        ({"a\u0000": 1}, "details.a\u0000"),
        ({"list": ["ok", "x\u0000"]}, "details.list[1]"),
    ],
)
def test_nul_characters_are_422(details: dict[str, Any], path: str) -> None:
    error = raises(body(dict(EVENT, details=details)))
    assert error.status == 422
    assert [e.path for e in error.errors] == [path]
