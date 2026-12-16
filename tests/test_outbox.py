"""Outbox tests that need no database: delivery classification, backoff, CLI arguments."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest
from starlette.testclient import TestClient

from tamper_evident_audit import ValidationError, canonicalize_str
from tamper_evident_audit.client import AuditClient, HttpResponse, build_event
from tamper_evident_audit.outbox import Outbox, Relay, deliver
from tamper_evident_audit.outbox.__main__ import _parse_args
from tamper_evident_audit.service import MemoryEventStore, create_app

BASE = "http://audit.test"
ACTOR = {"type": "user", "id": "u-123"}
RESOURCE = {"type": "document", "id": "doc-42"}


class ServiceTransport:
    """Sends requests into the real ASGI app, after replaying any scripted answers."""

    def __init__(self, store: MemoryEventStore) -> None:
        self.http = TestClient(create_app(store, authenticator=None))
        self.script: list[HttpResponse | OSError] = []
        self.calls = 0

    def __call__(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> HttpResponse:
        self.calls += 1
        if self.script:
            step = self.script.pop(0)
            if isinstance(step, OSError):
                raise step
            return step
        r = self.http.post(url[len(BASE) :], content=body, headers=dict(headers))
        return HttpResponse(r.status_code, r.content, {k.lower(): v for k, v in r.headers.items()})


@pytest.fixture
def store() -> MemoryEventStore:
    return MemoryEventStore()


@pytest.fixture
def transport(store: MemoryEventStore) -> ServiceTransport:
    return ServiceTransport(store)


@pytest.fixture
def client(transport: ServiceTransport) -> AuditClient:
    return AuditClient(BASE, max_attempts=1, transport=transport, sleep=lambda _: None)


def stored_text(**overrides: Any) -> str:
    event = build_event("document.delete", source="files-api", actor=ACTOR, resource=RESOURCE)
    data = {**event.to_dict(), **overrides}
    return canonicalize_str(data)


def test_deliver_success_returns_receipt(client: AuditClient, store: MemoryEventStore) -> None:
    text = stored_text()
    result = deliver(client, text)
    assert result.status == "delivered"
    assert result.receipt is not None and result.receipt.created
    assert [t for t, _ in store.entries] == [text]


def test_redelivery_is_deduplicated(client: AuditClient, store: MemoryEventStore) -> None:
    text = stored_text()
    deliver(client, text)
    again = deliver(client, text)
    assert again.status == "delivered"
    assert again.receipt is not None and not again.receipt.created
    assert len(store.entries) == 1


@pytest.mark.parametrize(
    "step", [ConnectionRefusedError("refused"), HttpResponse(503), HttpResponse(301)]
)
def test_transient_failure_means_retry(
    client: AuditClient, transport: ServiceTransport, step: HttpResponse | OSError
) -> None:
    transport.script.append(step)
    result = deliver(client, stored_text())
    assert result.status == "retry"
    assert result.receipt is None and result.error


def test_rejection_means_failed(client: AuditClient, transport: ServiceTransport) -> None:
    transport.script.append(HttpResponse(422, b'{"title": "Invalid event"}'))
    result = deliver(client, stored_text())
    assert result.status == "failed"
    assert "EventRejected" in result.error and "Invalid event" in result.error


def test_bad_receipt_means_failed(client: AuditClient, transport: ServiceTransport) -> None:
    transport.script.append(HttpResponse(201, b"{}"))
    result = deliver(client, stored_text())
    assert result.status == "failed"
    assert "InvalidReceipt" in result.error


@pytest.mark.parametrize("text", ["not json", "[]", '{"event_id": "x"}'])
def test_unreadable_row_fails_without_sending(
    client: AuditClient, transport: ServiceTransport, text: str
) -> None:
    result = deliver(client, text)
    assert result.status == "failed"
    assert result.error.startswith("unreadable outbox row")
    assert transport.calls == 0


def test_retry_delay_grows_and_is_capped(client: AuditClient) -> None:
    relay = Relay(client, retry_backoff=1.0, max_retry_backoff=10.0, jitter=lambda: 1.0)
    assert [relay.retry_delay(n) for n in (1, 2, 3, 4, 5, 6)] == [1, 2, 4, 8, 10, 10]
    low = Relay(client, retry_backoff=1.0, max_retry_backoff=10.0, jitter=lambda: 0.0)
    assert low.retry_delay(3) == 2.0  # never below half the ceiling


@pytest.mark.parametrize(
    "kwargs", [{"batch_size": 0}, {"retry_backoff": -1}, {"max_retry_backoff": -1}]
)
def test_bad_relay_configuration_is_refused(client: AuditClient, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Relay(client, **kwargs)


def test_outbox_validates_source() -> None:
    with pytest.raises(ValidationError):
        Outbox(source="")


def test_build_event_defaults() -> None:
    event = build_event("a.b", source="svc", actor=ACTOR, resource=RESOURCE, context={})
    assert event.context.source == "svc"
    with pytest.raises(ValueError, match="source"):
        build_event("a.b", source=None, actor=ACTOR, resource=RESOURCE)


def test_cli_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("AUDIT_SERVICE_URL", raising=False)
    args = _parse_args(["--database-url", "postgresql://db", "relay", "--service-url", BASE])
    assert (args.command, args.service_url, args.batch_size) == ("relay", BASE, 100)
    assert _parse_args(["--database-url", "x", "install"]).command == "install"
    for argv in (
        ["install"],
        ["--database-url", "x", "relay"],
        ["--database-url", "x", "relay", "--service-url", BASE, "--batch-size", "0"],
        ["--database-url", "x", "relay", "--service-url", BASE, "--poll-interval", "0"],
    ):
        with pytest.raises(SystemExit):
            _parse_args(argv)
