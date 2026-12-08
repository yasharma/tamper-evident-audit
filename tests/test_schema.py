"""Tests for the audit event schema and its validation."""

from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from tamper_evident_audit import (
    Actor,
    ActorType,
    AuditEvent,
    Context,
    FieldError,
    Outcome,
    Resource,
    ValidationError,
)
from tamper_evident_audit.schema import MAX_DETAILS_BYTES, MAX_DETAILS_DEPTH

EVENT_ID = "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f"


def valid_event() -> dict[str, Any]:
    return {
        "event_id": EVENT_ID,
        "occurred_at": "2024-01-31T12:00:00Z",
        "actor": {"type": "user", "id": "u-123", "name": "Example User"},
        "action": "document.delete",
        "resource": {"type": "document", "id": "doc-42"},
        "outcome": "success",
        "context": {"source": "files-api", "request_id": "req-1", "client_ip": "192.0.2.10"},
        "details": {"reason": "cleanup", "count": 3, "tags": ["a", "b"], "ok": True},
    }


def errors_of(data: Any) -> dict[str, str]:
    with pytest.raises(ValidationError) as info:
        AuditEvent.from_dict(data)
    return {e.path: e.message for e in info.value.errors}


# --- happy path -----------------------------------------------------------------


def test_from_dict_builds_typed_event():
    event = AuditEvent.from_dict(valid_event())
    assert event.event_id == EVENT_ID
    assert event.occurred_at == datetime(2024, 1, 31, 12, tzinfo=UTC)
    assert event.actor == Actor(type=ActorType.USER, id="u-123", name="Example User")
    assert event.resource == Resource(type="document", id="doc-42")
    assert event.outcome is Outcome.SUCCESS
    assert event.context.client_ip == "192.0.2.10"
    assert event.schema_version == 1


def test_to_dict_is_normalised_and_round_trips():
    data = valid_event()
    data["event_id"] = EVENT_ID.upper()
    data["occurred_at"] = "2024-01-31T14:00:00.5+02:00"
    data["context"]["client_ip"] = "2001:DB8:0:0::1"

    out = AuditEvent.from_dict(data).to_dict()

    assert out["event_id"] == EVENT_ID
    assert out["occurred_at"] == "2024-01-31T12:00:00.500000Z"
    assert out["context"]["client_ip"] == "2001:db8::1"
    assert out["schema_version"] == 1
    assert out["actor"]["type"] == "user"
    assert "name" not in out["resource"]  # absent optional fields are omitted
    assert AuditEvent.from_dict(out).to_dict() == out


def test_direct_construction_validates_and_normalises():
    event = AuditEvent(
        event_id=uuid.UUID(EVENT_ID),
        occurred_at=datetime(2024, 1, 31, 15, tzinfo=timezone(timedelta(hours=3))),
        actor=Actor(type="service", id="svc-a"),
        action="job.run",
        resource=Resource(type="job", id="j1"),
        outcome="failure",
        context=Context(source="scheduler"),
    )
    assert event.event_id == EVENT_ID
    assert event.occurred_at == datetime(2024, 1, 31, 12, tzinfo=UTC)
    assert event.actor.type is ActorType.SERVICE
    assert event.outcome is Outcome.FAILURE
    assert event.details == {}


def test_direct_construction_rejects_bad_values():
    with pytest.raises(ValidationError) as info:
        Actor(type="robot", id="")
    assert {e.path for e in info.value.errors} == {"type", "id"}


def test_event_is_immutable():
    event = AuditEvent.from_dict(valid_event())
    with pytest.raises(AttributeError):
        event.action = "other.action"  # type: ignore[misc]


def test_details_are_copied_from_input():
    data = valid_event()
    event = AuditEvent.from_dict(data)
    data["details"]["tags"].append("c")
    assert event.details["tags"] == ["a", "b"]
    out = event.to_dict()
    out["details"]["tags"].append("z")
    assert event.details["tags"] == ["a", "b"]


def test_optional_fields_may_be_omitted_or_null():
    data = valid_event()
    del data["details"]
    data["actor"]["name"] = None
    data["context"] = {"source": "files-api"}
    event = AuditEvent.from_dict(data)
    assert event.details == {}
    assert event.actor.name is None


# --- validation errors ----------------------------------------------------------


def test_all_errors_are_reported_together():
    data = valid_event()
    data["event_id"] = "not-a-uuid"
    data["actor"]["type"] = "robot"
    data["outcome"] = "maybe"
    del data["resource"]
    errors = errors_of(data)
    assert set(errors) == {"event_id", "actor.type", "outcome", "resource"}
    assert errors["resource"] == "is required"


def test_validation_error_is_a_value_error_with_readable_message():
    with pytest.raises(ValueError, match="event_id: must be a UUID"):
        AuditEvent.from_dict({**valid_event(), "event_id": "x"})


def test_unknown_fields_are_rejected_at_every_level():
    data = valid_event()
    data["extra"] = 1
    data["actor"]["email"] = "someone@example.com"
    assert set(errors_of(data)) == {"extra", "actor.email"}


@pytest.mark.parametrize("data", [None, [], "event", 42])
def test_top_level_must_be_object(data: Any):
    assert errors_of(data) == {"": "must be an object"}


def test_nested_must_be_object():
    assert errors_of({**valid_event(), "actor": "u-123"}) == {"actor": "must be an object"}


@pytest.mark.parametrize(
    "value",
    [
        "2024-01-31T12:00:00",  # no zone
        "2024-01-31 12:00:00Z",  # space separator
        "2024-01-31",
        "2024-13-01T00:00:00Z",  # bad month
        "2024-01-31T12:00:00.1234567Z",  # sub-microsecond
        "yesterday",
        1706702400,
    ],
)
def test_bad_timestamps(value: Any):
    assert "occurred_at" in errors_of({**valid_event(), "occurred_at": value})


def test_naive_datetime_is_rejected():
    with pytest.raises(ValidationError, match="time zone"):
        AuditEvent.from_dict({**valid_event(), "occurred_at": datetime(2024, 1, 1)})


@pytest.mark.parametrize(
    "action", ["User.Login", "user login", ".login", "login.", "user..login", "1user", ""]
)
def test_bad_actions(action: str):
    assert "action" in errors_of({**valid_event(), "action": action})


@pytest.mark.parametrize("action", ["login", "user.login", "invoice.line_item.approve"])
def test_good_actions(action: str):
    assert AuditEvent.from_dict({**valid_event(), "action": action}).action == action


def test_identifier_limits():
    data = valid_event()
    data["actor"]["id"] = "x" * 257
    data["resource"]["id"] = "bad\nid"
    data["resource"]["type"] = "Document"
    data["context"]["source"] = "files api"
    assert set(errors_of(data)) == {"actor.id", "resource.id", "resource.type", "context.source"}


def test_lone_surrogate_is_rejected():
    data = valid_event()
    data["actor"]["id"] = "u-\ud800"
    assert "actor.id" in errors_of(data)


def test_bad_ip_address():
    data = valid_event()
    data["context"]["client_ip"] = "999.1.1.1"
    assert errors_of(data) == {"context.client_ip": "must be an IPv4 or IPv6 address"}


@pytest.mark.parametrize("version", [0, 2, "1", True])
def test_schema_version_must_match(version: Any):
    assert "schema_version" in errors_of({**valid_event(), "schema_version": version})


# --- details --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("details", "path"),
    [
        ({"n": float("nan")}, "details.n"),
        ({"n": float("inf")}, "details.n"),
        ({"n": 2**53}, "details.n"),
        ({"n": -(2**53)}, "details.n"),
        ({"items": [1, {"when": datetime(2024, 1, 1)}]}, "details.items[1].when"),
        ({"s": {1, 2}}, "details.s"),
        ({"b": b"bytes"}, "details.b"),
        ({"k": "\udfff"}, "details.k"),
    ],
)
def test_details_reject_values_that_cannot_be_hashed_reliably(details: Any, path: str):
    assert path in errors_of({**valid_event(), "details": details})


def test_details_reject_non_string_keys():
    errors = errors_of({**valid_event(), "details": {"ok": 1, 2: "x"}})
    assert errors == {"details": "object key 2 must be a string"}


def test_details_must_be_object():
    assert errors_of({**valid_event(), "details": [1, 2]}) == {"details": "must be a JSON object"}


def test_details_safe_integer_bounds_are_inclusive():
    details = {"max": 2**53 - 1, "min": -(2**53 - 1), "f": 1.5, "none": None}
    assert AuditEvent.from_dict({**valid_event(), "details": details}).details == details


def test_details_depth_limit():
    ok: dict[str, Any] = {}
    node = ok
    for _ in range(MAX_DETAILS_DEPTH - 1):
        node["a"] = {}
        node = node["a"]
    AuditEvent.from_dict({**valid_event(), "details": copy.deepcopy(ok)})

    node["a"] = {}
    errors = errors_of({**valid_event(), "details": ok})
    assert any("deeper than" in m for m in errors.values())


def test_details_size_limit():
    filler = "x" * (MAX_DETAILS_BYTES - len('{"f":""}'))
    AuditEvent.from_dict({**valid_event(), "details": {"f": filler}})
    errors = errors_of({**valid_event(), "details": {"f": filler + "x"}})
    assert errors == {"details": f"must be at most {MAX_DETAILS_BYTES} bytes as JSON"}


def test_field_error_str():
    assert str(FieldError("actor.id", "is required")) == "actor.id: is required"
    assert str(FieldError("", "must be an object")) == "<root>: must be an object"
