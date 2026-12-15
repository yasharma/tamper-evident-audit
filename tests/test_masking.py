"""Tests for masking secrets and personal data in event details."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from tamper_evident_audit import REDACTED, Masker
from tamper_evident_audit.client import AuditClient, DeliveryFailed, HttpResponse, build_event
from tamper_evident_audit.masking import (
    DEFAULT_MASKER,
    MAX_MASK_DEPTH,
    PSEUDONYM_PREFIX,
    ValueRule,
    luhn_valid,
)
from tamper_evident_audit.outbox import Outbox

ACTOR = {"type": "user", "id": "u-123"}
RESOURCE = {"type": "document", "id": "doc-42"}
KEY = b"k" * 32


def mask(details: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    return Masker(**kwargs).mask(details)


# --- keys -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Password",
        "db_password",
        "userPassword",
        "new-password",
        "passwd",
        "client_secret",
        "access_token",
        "refreshToken",
        "api_key",
        "X-Api-Key",
        "apiKey",
        "Authorization",
        "Set-Cookie",
        "session_id",
        "private_key",
        "pin",
        "card_cvv",
        "otp",
    ],
)
def test_secret_keys_are_redacted(key: str) -> None:
    assert Masker().key_class(key) == "secret"
    assert mask({key: "s3cr3t"}) == {key: REDACTED}


@pytest.mark.parametrize(
    "key",
    [
        "email",
        "user_email",
        "emailAddress",
        "phone",
        "mobile_number",
        "ssn",
        "dob",
        "date_of_birth",
        "birthDate",
        "iban",
        "passport_number",
        "street_address",
    ],
)
def test_personal_keys_are_redacted(key: str) -> None:
    assert Masker().key_class(key) == "personal"
    assert mask({key: "x"}) == {key: REDACTED}


@pytest.mark.parametrize(
    "key",
    [
        "reason",
        "shipping",
        "spinner",
        "opinion",
        "adobe_id",
        "doc_id",
        "count",
        "pages",
        "author",
        "keyboard",
        "otpless_flow",
        "address_count",
    ],
)
def test_ordinary_keys_are_kept(key: str) -> None:
    assert Masker().key_class(key) is None
    assert mask({key: "plain"}) == {key: "plain"}


def test_secret_values_of_any_type_are_redacted_but_null_is_kept() -> None:
    details = {"token": {"a": 1}, "secret": [1, 2], "pin": 1234, "password": None}
    assert mask(details) == {
        "token": REDACTED,
        "secret": REDACTED,
        "pin": REDACTED,
        "password": None,
    }


def test_personal_values_keep_shape_null_and_booleans() -> None:
    details = {
        "email_verified": True,
        "phones": ["1", "2"],
        "email": None,
        "home_address": {"city": "X", "zip": 12345},
    }
    assert mask(details) == {
        "email_verified": True,
        "phones": [REDACTED, REDACTED],
        "email": None,
        "home_address": {"city": REDACTED, "zip": REDACTED},
    }


def test_nested_objects_and_arrays_are_masked() -> None:
    details = {
        "request": {"headers": {"Authorization": "x", "accept": "json"}},
        "items": [{"password": "p"}, {"name": "ok"}],
    }
    assert mask(details) == {
        "request": {"headers": {"Authorization": REDACTED, "accept": "json"}},
        "items": [{"password": REDACTED}, {"name": "ok"}],
    }


def test_input_is_not_modified() -> None:
    details = {"a": {"password": "p"}, "b": ["x@example.com"]}
    snapshot = json.loads(json.dumps(details))
    Masker().mask(details)
    assert details == snapshot


def test_extra_and_allowed_keys() -> None:
    masker = Masker(
        extra_secret_keys=["recovery_code"],
        extra_personal_keys=["employee_no"],
        allow_keys=["token_count"],
    )
    details = {"recoveryCode": "c", "employee_no": "e", "token_count": 12, "access_token": "t"}
    assert masker.mask(details) == {
        "recoveryCode": REDACTED,
        "employee_no": REDACTED,
        "token_count": 12,
        "access_token": REDACTED,
    }


def test_replacing_default_key_lists() -> None:
    masker = Masker(secret_keys=["hush"], personal_keys=[])
    assert masker.mask({"password": "p", "hush": "h", "email": "e"}) == {
        "password": "p",
        "hush": REDACTED,
        "email": "e",
    }


def test_empty_key_terms_are_refused() -> None:
    with pytest.raises(ValueError):
        Masker(extra_secret_keys=["--"])


# --- value patterns -----------------------------------------------------------------

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("contact bob@example.com now", "contact [REDACTED:email] now"),
        ("a.b+c@mail.example.org", "[REDACTED:email]"),
        (f"token {JWT} used", "token [REDACTED:jwt] used"),
        ("Authorization: Bearer abc123.def456", "Authorization: [REDACTED:credential]"),
        ("basic dXNlcjpwYXNzd29yZA==", "[REDACTED:credential]"),
        ("Bearer authentication failed", "Bearer authentication failed"),
        (
            "postgresql://app:hunter2@db.example/x",
            "postgresql://[REDACTED:url-password]@db.example/x",
        ),
        ("https://user@example.com/", "https://[REDACTED:email]/"),
        (f"key: {PEM} end", "key: [REDACTED:private-key] end"),
        ("-----BEGIN PRIVATE KEY-----\nMIIE truncated", "[REDACTED:private-key]"),
        ("card 4111 1111 1111 1111 ok", "card [REDACTED:card] ok"),
        ("card 4111-1111-1111-1111", "card [REDACTED:card]"),
        ("pan 4111111111111111", "pan [REDACTED:card]"),
        ("order 4111111111111112", "order 4111111111111112"),  # fails Luhn
        ("id 0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f", "id 0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f"),
        ("at 2024-01-31T12:00:00Z", "at 2024-01-31T12:00:00Z"),
        ("nothing here", "nothing here"),
    ],
)
def test_value_patterns(text: str, expected: str) -> None:
    assert Masker().mask_text(text) == expected
    assert mask({"note": text, "list": [text]}) == {"note": expected, "list": [expected]}


def test_value_rules_apply_under_allowed_keys_too() -> None:
    masker = Masker(allow_keys=["token"])
    assert masker.mask({"token": f"x {JWT}"}) == {"token": "x [REDACTED:jwt]"}


def test_custom_value_rules() -> None:
    rule = ValueRule("ticket", re.compile(r"T-\d+"), accept=lambda s: s != "T-0")
    masker = Masker(value_rules=[rule])
    assert masker.mask_text("T-12 T-0 bob@example.com") == "[REDACTED:ticket] T-0 bob@example.com"


@pytest.mark.parametrize(
    ("digits", "valid"),
    [("4111111111111111", True), ("79927398713", True), ("79927398710", False), ("", False)],
)
def test_luhn(digits: str, valid: bool) -> None:
    assert luhn_valid(digits) is valid


def test_non_strings_pass_through() -> None:
    details = {"n": 4111111111111111, "f": 1.5, "b": False, "z": None}
    assert mask(details) == details


# --- pseudonyms ---------------------------------------------------------------------


def test_pseudonyms_are_stable_keyed_and_hide_the_value() -> None:
    a = Masker(pseudonym_key=KEY)
    b = Masker(pseudonym_key=b"other-key-of-16-bytes")
    first = a.mask({"email": "bob@example.com"})["email"]
    assert first == a.mask({"user_email": "bob@example.com"})["user_email"]
    assert first.startswith(PSEUDONYM_PREFIX)
    assert len(first) == len(PSEUDONYM_PREFIX) + 32
    assert "bob" not in first
    assert first != a.mask({"email": "alice@example.com"})["email"]
    assert first != b.mask({"email": "bob@example.com"})["email"]


def test_pseudonyms_cover_numbers_and_leave_secrets_redacted() -> None:
    out = Masker(pseudonym_key=KEY).mask({"phone": 5551234, "password": "p", "dob": None})
    assert out["phone"].startswith(PSEUDONYM_PREFIX)
    assert out["password"] == REDACTED
    assert out["dob"] is None


def test_pseudonym_key_must_be_long_enough() -> None:
    with pytest.raises(ValueError):
        Masker(pseudonym_key=b"short")
    with pytest.raises(ValueError):
        Masker().pseudonym("x")


# --- robustness ---------------------------------------------------------------------


def test_deep_nesting_is_cut_off_safely() -> None:
    deep: Any = "bob@example.com"
    for _ in range(MAX_MASK_DEPTH * 4):
        deep = {"next": deep}
    out: Any = Masker().mask(deep)
    while isinstance(out, dict):
        out = out["next"]
    assert out == REDACTED


def test_masking_is_deterministic() -> None:
    details = {"email": "e", "note": f"{JWT} bob@example.com", "list": [{"pin": 1}]}
    assert Masker().mask(details) == Masker().mask(details)


# --- integration --------------------------------------------------------------------

SENSITIVE = {"reason": "reset for bob@example.com", "new_password": "hunter2"}
MASKED = {"reason": "reset for [REDACTED:email]", "new_password": REDACTED}


def test_build_event_masks_by_default_and_can_opt_out() -> None:
    masked = build_event("a.b", source="svc", actor=ACTOR, resource=RESOURCE, details=SENSITIVE)
    assert masked.details == MASKED
    raw = build_event(
        "a.b", source="svc", actor=ACTOR, resource=RESOURCE, details=SENSITIVE, masker=None
    )
    assert raw.details == SENSITIVE


def test_client_sends_masked_details() -> None:
    sent: list[dict[str, Any]] = []

    def transport(url: str, body: bytes, headers: Any, timeout: float) -> HttpResponse:
        sent.append(json.loads(body))
        return HttpResponse(503)

    client = AuditClient("http://audit.test", source="svc", transport=transport, max_attempts=1)
    assert client.masker is DEFAULT_MASKER
    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE, details=SENSITIVE)
    assert event.details == MASKED
    with pytest.raises(DeliveryFailed):
        client.emit("a.b", actor=ACTOR, resource=RESOURCE, details=SENSITIVE)
    assert sent[0]["details"] == MASKED


def test_client_with_custom_masker() -> None:
    client = AuditClient("http://audit.test", source="svc", masker=Masker(pseudonym_key=KEY))
    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE, details={"email": "x@y.io"})
    assert event.details["email"].startswith(PSEUDONYM_PREFIX)


class FakeConnection:
    """Just enough of a psycopg connection for ``enqueue``'s first INSERT."""

    def __init__(self) -> None:
        self.params: list[tuple[Any, ...]] = []

    def execute(self, query: bytes, params: tuple[Any, ...]) -> FakeConnection:
        self.params.append(params)
        return self

    def fetchone(self) -> tuple[int]:
        return (1,)


def test_outbox_stores_masked_details() -> None:
    conn = FakeConnection()
    event = Outbox(source="svc").record(
        conn,  # type: ignore[arg-type]
        "a.b",
        actor=ACTOR,
        resource=RESOURCE,
        details=SENSITIVE,
    )
    assert event.details == MASKED
    stored = json.loads(conn.params[0][1])
    assert stored["details"] == MASKED
    assert "hunter2" not in conn.params[0][1]

    unmasked = Outbox(source="svc", masker=None).record(
        conn,  # type: ignore[arg-type]
        "a.b",
        actor=ACTOR,
        resource=RESOURCE,
        details=SENSITIVE,
    )
    assert unmasked.details == SENSITIVE
