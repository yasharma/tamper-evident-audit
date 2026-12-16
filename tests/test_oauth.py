"""Tests for sender-side tokens: ``ClientCredentials`` and ``AuditClient(token=...)``."""

from __future__ import annotations

import base64
import json
import urllib.parse
from collections.abc import Mapping
from typing import Any

import pytest

from tamper_evident_audit.canonical import canonicalize
from tamper_evident_audit.client import (
    AuditClient,
    DeliveryFailed,
    EventRejected,
    HttpResponse,
    TokenError,
    Unauthorized,
)
from tamper_evident_audit.oauth import ClientCredentials
from tamper_evident_audit.outbox.relay import deliver

TOKEN_URL = "https://idp.example.test/oauth2/token"
BASE = "https://audit.example.test"
ACTOR = {"type": "service", "id": "svc-files"}
RESOURCE = {"type": "document", "id": "doc-1"}


def json_response(status: int, body: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(body).encode(), {"content-type": "application/json"})


class Scripted:
    """A transport answering from a script and recording each request."""

    def __init__(self, *answers: HttpResponse | OSError) -> None:
        self.answers = list(answers)
        self.requests: list[tuple[str, bytes, dict[str, str]]] = []

    def __call__(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> HttpResponse:
        self.requests.append((url, body, dict(headers)))
        answer = self.answers.pop(0)
        if isinstance(answer, OSError):
            raise answer
        return answer


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def token_answer(token: str = "tok-1", expires_in: Any = 300) -> HttpResponse:
    body: dict[str, Any] = {"access_token": token, "token_type": "Bearer"}
    if expires_in is not None:
        body["expires_in"] = expires_in
    return json_response(200, body)


def credentials(transport: Scripted, clock: Clock | None = None, **kwargs: Any) -> Any:
    return ClientCredentials(
        TOKEN_URL,
        client_id="files api",
        client_secret="s3cr:et",
        transport=transport,
        clock=clock or Clock(),
        **kwargs,
    )


# ------------------------------------------------------------------- ClientCredentials


def test_token_request_follows_rfc_6749() -> None:
    transport = Scripted(token_answer())
    provider = credentials(transport, scope="audit.write", audience="audit-service")
    assert provider() == "tok-1"
    url, body, headers = transport.requests[0]
    assert url == TOKEN_URL
    assert urllib.parse.parse_qs(body.decode()) == {
        "grant_type": ["client_credentials"],
        "scope": ["audit.write"],
        "audience": ["audit-service"],
    }
    assert headers["content-type"] == "application/x-www-form-urlencoded"
    scheme, encoded = headers["authorization"].split(" ")
    assert scheme == "Basic"
    # id and secret are form-encoded before Basic encoding (RFC 6749 §2.3.1).
    assert base64.b64decode(encoded).decode() == "files+api:s3cr%3Aet"


def test_token_is_cached_until_shortly_before_expiry() -> None:
    clock = Clock()
    transport = Scripted(token_answer("tok-1", 300), token_answer("tok-2", 300))
    provider = credentials(transport, clock)
    assert provider() == "tok-1"
    clock.now = 269
    assert provider() == "tok-1"
    clock.now = 270  # 30 s refresh margin
    assert provider() == "tok-2"
    assert len(transport.requests) == 2


def test_invalidate_forces_a_new_token() -> None:
    transport = Scripted(token_answer("tok-1"), token_answer("tok-2"))
    provider = credentials(transport)
    assert provider() == "tok-1"
    provider.invalidate()
    assert provider() == "tok-2"


def test_missing_expires_in_uses_default_lifetime() -> None:
    clock = Clock()
    transport = Scripted(token_answer(expires_in=None), token_answer("tok-2"))
    provider = credentials(transport, clock, default_lifetime=60)
    provider()
    clock.now = 31
    assert provider() == "tok-2"


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (json_response(401, {"error": "invalid_client"}), "invalid_client"),
        (
            json_response(400, {"error": "invalid_scope", "error_description": "no"}),
            "invalid_scope: no",
        ),
        (HttpResponse(403, b"<html>"), "without JSON"),
        (json_response(200, {"token_type": "Bearer"}), "no access_token"),
        (json_response(200, {"access_token": "t", "token_type": "mac"}), "token_type"),
    ],
)
def test_refused_token_requests_raise_token_error(answer: HttpResponse, message: str) -> None:
    with pytest.raises(TokenError, match=message):
        credentials(Scripted(answer))()


@pytest.mark.parametrize("answer", [HttpResponse(503), HttpResponse(429), ConnectionError("x")])
def test_transient_token_failures_raise_oserror(answer: Any) -> None:
    with pytest.raises(OSError):
        credentials(Scripted(answer))()


def test_token_url_must_be_https_except_loopback() -> None:
    with pytest.raises(ValueError, match="https"):
        ClientCredentials("http://idp.example.test/token", client_id="a", client_secret="b")
    with pytest.raises(ValueError):
        ClientCredentials("ftp://idp.example.test/token", client_id="a", client_secret="b")
    with pytest.raises(ValueError):
        ClientCredentials(TOKEN_URL, client_id="a", client_secret="")
    ClientCredentials("http://127.0.0.1:8081/token", client_id="a", client_secret="b")


def test_repr_hides_the_secret() -> None:
    assert "s3cr" not in repr(credentials(Scripted()))


# -------------------------------------------------------------- AuditClient(token=...)


class Tokens:
    """A token provider that hands out tok-1, tok-2, ... and counts invalidations."""

    def __init__(self) -> None:
        self.issued = 0
        self.current: str | None = None
        self.invalidated = 0

    def __call__(self) -> str:
        if self.current is None:
            self.issued += 1
            self.current = f"tok-{self.issued}"
        return self.current

    def invalidate(self) -> None:
        self.invalidated += 1
        self.current = None


PROBLEM_401 = json_response(401, {"title": "Unauthorized", "detail": "expired", "status": 401})
PROBLEM_403 = json_response(403, {"title": "Forbidden", "detail": "scope", "status": 403})


def audit_client(transport: Scripted, token: Any, **kwargs: Any) -> AuditClient:
    return AuditClient(
        BASE, source="files-api", token=token, transport=transport, sleep=lambda _: None, **kwargs
    )


def test_client_sends_bearer_token() -> None:
    transport = Scripted(HttpResponse(500))
    with pytest.raises(DeliveryFailed):
        audit_client(transport, Tokens(), max_attempts=1).emit(
            "document.delete", actor=ACTOR, resource=RESOURCE
        )
    assert transport.requests[0][2]["authorization"] == "Bearer tok-1"


def test_401_refreshes_the_token_once_then_raises() -> None:
    tokens = Tokens()
    transport = Scripted(PROBLEM_401, PROBLEM_401)
    with pytest.raises(Unauthorized) as info:
        audit_client(transport, tokens).emit("document.delete", actor=ACTOR, resource=RESOURCE)
    assert info.value.status == 401
    assert isinstance(info.value, EventRejected)  # callers catching EventRejected still work
    assert [r[2]["authorization"] for r in transport.requests] == [
        "Bearer tok-1",
        "Bearer tok-2",
    ]
    assert tokens.invalidated == 1


def test_403_is_unauthorized_without_retry() -> None:
    transport = Scripted(PROBLEM_403)
    with pytest.raises(Unauthorized) as info:
        audit_client(transport, Tokens()).emit("document.delete", actor=ACTOR, resource=RESOURCE)
    assert info.value.status == 403
    assert len(transport.requests) == 1


def test_401_without_token_provider_is_unauthorized() -> None:
    transport = Scripted(PROBLEM_401)
    with pytest.raises(Unauthorized):
        audit_client(transport, None).emit("document.delete", actor=ACTOR, resource=RESOURCE)
    assert "authorization" not in transport.requests[0][2]


def test_token_errors() -> None:
    def refused() -> str:
        raise TokenError("invalid_client")

    with pytest.raises(Unauthorized, match="invalid_client"):
        audit_client(Scripted(), refused).emit("document.delete", actor=ACTOR, resource=RESOURCE)
    with pytest.raises(Unauthorized, match="malformed"):
        audit_client(Scripted(), lambda: "a b").emit(
            "document.delete", actor=ACTOR, resource=RESOURCE
        )


def test_transient_token_failure_is_retried() -> None:
    calls = []

    def flaky() -> str:
        calls.append(1)
        if len(calls) == 1:
            raise ConnectionError("idp down")
        return "tok"

    transport = Scripted(HttpResponse(503))
    with pytest.raises(DeliveryFailed, match="503"):
        audit_client(transport, flaky, max_attempts=2).emit(
            "document.delete", actor=ACTOR, resource=RESOURCE
        )
    assert len(calls) == 2 and len(transport.requests) == 1


def test_relay_retries_instead_of_parking_on_auth_failures() -> None:
    client = audit_client(Scripted(PROBLEM_403), Tokens())
    event = client.build_event("document.delete", actor=ACTOR, resource=RESOURCE)
    delivery = deliver(client, canonicalize(event.to_dict()).decode())
    assert delivery.status == "retry"
    assert "403" in delivery.error


# ------------------------------------------------------------------------ relay CLI


def test_relay_cli_builds_client_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    from tamper_evident_audit.outbox.__main__ import _parse_args, build_client

    for name in ("AUDIT_TOKEN_URL", "AUDIT_CLIENT_ID", "AUDIT_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    base = ["--database-url", "postgresql://h/db", "relay", "--service-url", BASE]
    assert build_client(_parse_args(base))._token is None
    with_token = [*base, "--token-url", TOKEN_URL, "--client-id", "files-api"]
    with pytest.raises(SystemExit):
        _parse_args(with_token)  # no secret in the environment
    monkeypatch.setenv("AUDIT_CLIENT_SECRET", "s3cret")
    token = build_client(_parse_args(with_token))._token
    assert isinstance(token, ClientCredentials)
    assert (token.client_id, token.scope) == ("files-api", "audit.write")
