"""Tests for the client library (``AuditClient.emit``)."""

from __future__ import annotations

import json
import socket
import threading
import uuid
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

import pytest
from starlette.testclient import TestClient

from tamper_evident_audit import Actor, Outcome, Resource, ValidationError, verify_chain
from tamper_evident_audit.client import (
    AuditClient,
    DeliveryFailed,
    EventRejected,
    HttpResponse,
    InvalidReceipt,
    Receipt,
)
from tamper_evident_audit.service import MemoryEventStore, create_app

BASE = "http://audit.test"
ACTOR = {"type": "user", "id": "u-123"}
RESOURCE = {"type": "document", "id": "doc-42"}


class AppTransport:
    """Routes requests into the real ASGI app; can inject failures before it."""

    def __init__(self, store: MemoryEventStore) -> None:
        self.http = TestClient(create_app(store, authenticator=None))
        self.calls: list[tuple[str, bytes, dict[str, str], float]] = []
        self.script: list[HttpResponse | OSError] = []

    def __call__(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> HttpResponse:
        self.calls.append((url, body, dict(headers), timeout))
        if self.script:
            step = self.script.pop(0)
            if isinstance(step, OSError):
                raise step
            return step
        assert url.startswith(BASE)
        r = self.http.post(url[len(BASE) :], content=body, headers=dict(headers))
        return HttpResponse(r.status_code, r.content, {k.lower(): v for k, v in r.headers.items()})


@pytest.fixture
def store() -> MemoryEventStore:
    return MemoryEventStore()


@pytest.fixture
def transport(store: MemoryEventStore) -> AppTransport:
    return AppTransport(store)


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def client(transport: AppTransport, sleeps: list[float]) -> AuditClient:
    return AuditClient(
        BASE, source="files-api", transport=transport, sleep=sleeps.append, jitter=lambda: 0.5
    )


def stored_pairs(store: MemoryEventStore) -> list[Any]:
    return [(json.loads(text), link) for text, link in store.entries]


def test_emit_stores_event_and_returns_verified_receipt(
    client: AuditClient, transport: AppTransport, store: MemoryEventStore
) -> None:
    receipt = client.emit(
        "document.delete", actor=ACTOR, resource=RESOURCE, details={"reason": "expired"}
    )
    assert isinstance(receipt, Receipt)
    assert receipt.created is True
    assert receipt.link.sequence == 1
    url, body, headers, timeout = transport.calls[0]
    assert url == f"{BASE}/v1/events"
    assert headers["content-type"] == "application/json"
    assert headers["user-agent"].startswith("tamper-evident-audit/")
    assert timeout == 5.0
    sent = json.loads(body)
    assert sent["event_id"] == receipt.event_id
    assert sent["context"] == {"source": "files-api"}
    assert sent["outcome"] == "success"
    assert sent["details"] == {"reason": "expired"}
    verify_chain(stored_pairs(store))


def test_emit_accepts_schema_objects_and_explicit_fields(client: AuditClient) -> None:
    event_id = uuid.uuid4()
    when = datetime(2024, 1, 31, 12, tzinfo=UTC)
    receipt = client.emit(
        "user.login",
        actor=Actor(type="service", id="svc-1"),  # type: ignore[arg-type]
        resource=Resource(type="session", id="s-9"),
        outcome=Outcome.DENIED,
        context={"request_id": "req-1"},
        event_id=event_id,
        occurred_at=when,
    )
    assert receipt.event_id == str(event_id)


def test_context_mapping_gets_default_source(client: AuditClient) -> None:
    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE, context={"trace_id": "t"})
    assert event.context.source == "files-api"
    assert event.context.trace_id == "t"


def test_missing_source_is_an_error(transport: AppTransport) -> None:
    client = AuditClient(BASE, transport=transport)
    with pytest.raises(ValueError, match="source"):
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert transport.calls == []


def test_invalid_event_raises_before_sending(client: AuditClient, transport: AppTransport) -> None:
    with pytest.raises(ValidationError) as info:
        client.emit("Not Valid", actor={"type": "robot"}, resource=RESOURCE)
    paths = {e.path for e in info.value.errors}
    assert {"action", "actor.type", "actor.id"} <= paths
    assert transport.calls == []


def test_resend_of_same_event_is_idempotent(client: AuditClient, store: MemoryEventStore) -> None:
    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE)
    first = client.send(event)
    again = client.send(event)
    assert first.created and not again.created
    assert again.link == first.link
    assert len(store.entries) == 1


def test_transient_failures_are_retried_with_same_body(
    client: AuditClient, transport: AppTransport, sleeps: list[float], store: MemoryEventStore
) -> None:
    transport.script = [
        ConnectionRefusedError("refused"),
        HttpResponse(503),
        TimeoutError("timed out"),
    ]
    receipt = client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert receipt.created
    assert len(transport.calls) == 4
    assert len({call[1] for call in transport.calls}) == 1  # identical bytes every time
    assert sleeps == [0.1, 0.2, 0.4]  # jitter 0.5 x 0.2 * 2**n
    assert len(store.entries) == 1


def test_lost_reply_retry_yields_existing_link(
    client: AuditClient, transport: AppTransport, store: MemoryEventStore
) -> None:
    """The first attempt is stored but its reply is lost; the retry gets a 200."""
    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE)
    first = client.send(event)
    transport.script = [ConnectionResetError("reset")]
    receipt = client.send(event)
    assert receipt.link == first.link and not receipt.created
    assert len(store.entries) == 1


def test_retry_after_is_honoured_and_capped(transport: AppTransport, sleeps: list[float]) -> None:
    client = AuditClient(
        BASE, source="x", transport=transport, sleep=sleeps.append, max_backoff=3.0
    )
    transport.script = [
        HttpResponse(429, headers={"retry-after": "2"}),
        HttpResponse(503, headers={"retry-after": "120"}),
    ]
    client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert sleeps == [2.0, 3.0]


def test_backoff_is_capped(transport: AppTransport, sleeps: list[float]) -> None:
    client = AuditClient(
        BASE,
        source="x",
        transport=transport,
        sleep=sleeps.append,
        jitter=lambda: 1.0,
        backoff=1.0,
        max_backoff=3.0,
        max_attempts=5,
    )
    transport.script = [HttpResponse(500)] * 5
    with pytest.raises(DeliveryFailed) as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert sleeps == [1.0, 2.0, 3.0, 3.0]
    assert info.value.attempts == 5
    assert "HTTP 500" in str(info.value)


def test_gives_up_after_max_attempts(transport: AppTransport, sleeps: list[float]) -> None:
    client = AuditClient(BASE, source="x", transport=transport, sleep=sleeps.append, max_attempts=2)
    transport.script = [OSError("down"), OSError("still down")]
    with pytest.raises(DeliveryFailed, match="still down") as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert info.value.attempts == 2
    assert len(sleeps) == 1


def test_conflict_is_rejected_without_retry(
    client: AuditClient, transport: AppTransport, sleeps: list[float]
) -> None:
    event_id = uuid.uuid4()
    client.emit("a.b", actor=ACTOR, resource=RESOURCE, event_id=event_id)
    with pytest.raises(EventRejected) as info:
        client.emit("a.c", actor=ACTOR, resource=RESOURCE, event_id=event_id)
    assert info.value.status == 409
    assert info.value.title == "Event ID conflict"
    assert len(transport.calls) == 2
    assert sleeps == []


def test_server_side_422_lists_field_errors(client: AuditClient) -> None:
    # U+0000 passes local validation but PostgreSQL cannot store it, so the service refuses.
    with pytest.raises(EventRejected) as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE, details={"note": "a\0b"})
    assert info.value.status == 422
    assert [e.path for e in info.value.errors] == ["details.note"]


def test_rejection_without_problem_body(client: AuditClient, transport: AppTransport) -> None:
    transport.script = [HttpResponse(403, b"<html>no</html>")]
    with pytest.raises(EventRejected) as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert info.value.status == 403
    assert info.value.title == "HTTP 403"


def test_unexpected_status_fails_without_retry(
    client: AuditClient, transport: AppTransport
) -> None:
    transport.script = [HttpResponse(302, headers={"location": "http://elsewhere"})]
    with pytest.raises(DeliveryFailed, match="unexpected HTTP 302"):
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert len(transport.calls) == 1


def _receipt_body(client: AuditClient, **changes: Any) -> tuple[Any, HttpResponse]:
    """An event plus a genuine receipt for it, with ``changes`` applied."""
    from tamper_evident_audit import HashChain

    event = client.build_event("a.b", actor=ACTOR, resource=RESOURCE)
    body = {"event_id": event.event_id, **HashChain().append(event).to_dict(), **changes}
    return event, HttpResponse(201, json.dumps(body).encode())


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"event_digest": "a" * 64}, "event_digest"),
        ({"entry_hash": "b" * 64}, "entry_hash"),
        ({"event_id": str(uuid.uuid4())}, "receipt is for event"),
        ({"prev_hash": "zz"}, "malformed chain link"),
        ({"sequence": "1"}, "not an integer"),
        ({"sequence": None}, "not an integer"),
    ],
)
def test_receipt_that_does_not_match_is_rejected(
    client: AuditClient, transport: AppTransport, changes: dict[str, Any], message: str
) -> None:
    event, response = _receipt_body(client, **changes)
    transport.script = [response]
    with pytest.raises(InvalidReceipt, match=message):
        client.send(event)


def test_unreadable_receipt_is_rejected(client: AuditClient, transport: AppTransport) -> None:
    transport.script = [HttpResponse(201, b"{}")]
    with pytest.raises(InvalidReceipt, match="unreadable"):
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)


def test_genuine_receipt_is_accepted(client: AuditClient, transport: AppTransport) -> None:
    event, response = _receipt_body(client)
    transport.script = [response]
    assert client.send(event).link.sequence == 1


@pytest.mark.parametrize(
    ("url", "kwargs"),
    [
        ("ftp://audit.test", {}),
        ("file:///etc/passwd", {}),
        ("audit.test", {}),
        ("http://audit.test?x=1", {}),
        (BASE, {"max_attempts": 0}),
        (BASE, {"timeout": 0}),
        (BASE, {"backoff": -1}),
    ],
)
def test_bad_configuration_is_refused(url: str, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        AuditClient(url, **kwargs)


def test_bad_source_is_refused() -> None:
    with pytest.raises(ValidationError):
        AuditClient(BASE, source="Not A Token")


def test_custom_headers_and_trailing_slash(transport: AppTransport) -> None:
    client = AuditClient(
        BASE + "/", source="x", transport=transport, headers={"Authorization": "Bearer t"}
    )
    client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    url, _, headers, _ = transport.calls[0]
    assert url == f"{BASE}/v1/events"
    assert headers["authorization"] == "Bearer t"


# ------------------------------------------------------------ real HTTP, default transport


@pytest.fixture
def live_url(store: MemoryEventStore) -> Iterator[str]:
    """Serve the app with uvicorn on a free local port for the duration of a test."""
    import uvicorn

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(create_app(store, authenticator=None), log_level="warning")
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        for _ in range(500):
            if server.started:
                break
            threading.Event().wait(0.01)
        assert server.started
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(5)
        sock.close()


def test_end_to_end_over_http(live_url: str, store: MemoryEventStore) -> None:
    client = AuditClient(live_url, source="files-api", max_attempts=1)
    first = client.emit("document.delete", actor=ACTOR, resource=RESOURCE)
    second = client.emit("document.read", actor=ACTOR, resource=RESOURCE)
    assert (first.link.sequence, second.link.sequence) == (1, 2)
    assert second.link.prev_hash == first.link.entry_hash
    with pytest.raises(EventRejected) as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE, details={"x": "\0"})
    assert info.value.status == 422
    verify_chain(stored_pairs(store))


def test_connection_refused_is_delivery_failure() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here now
    client = AuditClient(f"http://127.0.0.1:{port}", source="x", max_attempts=2, backoff=0)
    with pytest.raises(DeliveryFailed) as info:
        client.emit("a.b", actor=ACTOR, resource=RESOURCE)
    assert info.value.attempts == 2
