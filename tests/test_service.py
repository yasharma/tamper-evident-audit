"""HTTP tests for ``POST /v1/events`` against the in-memory store."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from starlette.testclient import TestClient

from tamper_evident_audit import GENESIS_HASH, ChainLink, verify_chain
from tamper_evident_audit.service import (
    MAX_BODY_BYTES,
    AppendResult,
    IdempotencyConflict,
    MemoryEventStore,
    create_app,
)

URL = "/v1/events"


def make_event(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": "2024-05-01T08:30:00Z",
        "actor": {"type": "service", "id": "svc-reports"},
        "action": "report.export",
        "resource": {"type": "report", "id": "r-7"},
        "outcome": "success",
        "context": {"source": "reports-api"},
        "details": {"format": "csv", "rows": 120},
    }
    data.update(overrides)
    return data


@pytest.fixture
def store() -> MemoryEventStore:
    return MemoryEventStore()


@pytest.fixture
def client(store: MemoryEventStore) -> Iterator[TestClient]:
    with TestClient(create_app(store, authenticator=None)) as test_client:
        yield test_client


def assert_problem(response: Any, status: int) -> dict[str, Any]:
    assert response.status_code == status
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["status"] == status
    assert body["title"]
    return body


def test_new_event_is_created_and_chained(client: TestClient, store: MemoryEventStore) -> None:
    first = client.post(URL, json=make_event())
    second = client.post(URL, json=make_event())
    assert (first.status_code, second.status_code) == (201, 201)
    a, b = first.json(), second.json()
    assert a["sequence"] == 1 and a["prev_hash"] == GENESIS_HASH
    assert b["sequence"] == 2 and b["prev_hash"] == a["entry_hash"]
    entries = store.entries
    verify_chain([(json.loads(text), link) for text, link in entries])
    assert [link.to_dict() for _, link in entries] == [
        {k: v for k, v in r.items() if k != "event_id"} for r in (a, b)
    ]


def test_response_echoes_normalised_event_id(client: TestClient) -> None:
    event_id = str(uuid.uuid4())
    response = client.post(URL, json=make_event(event_id=event_id.upper()))
    assert response.json()["event_id"] == event_id


def test_retry_is_idempotent(client: TestClient, store: MemoryEventStore) -> None:
    event = make_event()
    created = client.post(URL, json=event)
    # Same event, spelled differently on the wire: still the same canonical event.
    respelled = dict(
        event, event_id=event["event_id"].upper(), occurred_at="2024-05-01T10:30:00+02:00"
    )
    replay = client.post(URL, json=respelled)
    assert (created.status_code, replay.status_code) == (201, 200)
    assert replay.json() == created.json()
    assert len(store.entries) == 1


def test_same_id_with_different_content_is_409(client: TestClient, store: MemoryEventStore) -> None:
    event = make_event()
    assert client.post(URL, json=event).status_code == 201
    body = assert_problem(client.post(URL, json=dict(event, outcome="failure")), 409)
    assert event["event_id"] in body["detail"]
    assert len(store.entries) == 1


def test_schema_violation_is_422_listing_every_problem(client: TestClient) -> None:
    event = make_event(action="BAD", actor={"type": "robot"})
    body = assert_problem(client.post(URL, json=event), 422)
    paths = {e["path"] for e in body["errors"]}
    assert paths == {"action", "actor.type", "actor.id"}
    assert all(e["message"] for e in body["errors"])


def test_malformed_json_is_400(client: TestClient) -> None:
    response = client.post(URL, content=b"{nope", headers={"content-type": "application/json"})
    assert_problem(response, 400)


@pytest.mark.parametrize("content_type", [None, "text/plain", "application/x-www-form-urlencoded"])
def test_non_json_content_type_is_415(client: TestClient, content_type: str | None) -> None:
    headers = {"content-type": content_type} if content_type else {}
    response = client.post(URL, content=json.dumps(make_event()), headers=headers)
    assert_problem(response, 415)


@pytest.mark.parametrize(
    "content_type", ["application/json; charset=utf-8", "Application/JSON", "application/x+json"]
)
def test_json_content_types_are_accepted(client: TestClient, content_type: str) -> None:
    response = client.post(
        URL, content=json.dumps(make_event()), headers={"content-type": content_type}
    )
    assert response.status_code == 201


def test_oversized_body_is_413(client: TestClient, store: MemoryEventStore) -> None:
    payload = b" " * (MAX_BODY_BYTES + 1)
    response = client.post(URL, content=payload, headers={"content-type": "application/json"})
    assert_problem(response, 413)
    assert store.entries == []


def test_oversized_streamed_body_is_413(client: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(MAX_BODY_BYTES // 1024 + 2):
            yield b" " * 1024

    response = client.post(URL, content=chunks(), headers={"content-type": "application/json"})
    assert_problem(response, 413)


def test_only_get_and_post_are_allowed(client: TestClient) -> None:
    assert client.put(URL, json=make_event()).status_code == 405
    assert client.delete(f"{URL}/{uuid.uuid4()}").status_code == 405


def test_store_failure_is_503_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    class BrokenStore:
        async def append(self, event_id: str, canonical_event: str) -> AppendResult:
            raise OSError("database is down")

    with TestClient(create_app(BrokenStore(), authenticator=None)) as client:
        body = assert_problem(client.post(URL, json=make_event()), 503)
    assert "retry" in body["detail"]
    assert "database is down" in caplog.text


def test_memory_store_rejects_conflicting_content() -> None:
    import asyncio

    store = MemoryEventStore()
    event_id = str(uuid.uuid4())

    async def run() -> None:
        first = await store.append(event_id, '{"a":1}')
        assert first.created and first.link == ChainLink.create(
            1, GENESIS_HASH, first.link.event_digest
        )
        again = await store.append(event_id, '{"a":1}')
        assert again == AppendResult(event_id, first.link, created=False)
        with pytest.raises(IdempotencyConflict):
            await store.append(event_id, '{"a":2}')

    asyncio.run(run())


def test_cli_requires_a_database(monkeypatch: pytest.MonkeyPatch) -> None:
    from tamper_evident_audit.service.__main__ import _parse_args

    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit):
        _parse_args([])
    with pytest.raises(SystemExit):
        _parse_args(["--database-url", "postgresql://h/db", "--pool-size", "0"])
    args = _parse_args(
        ["--database-url", "postgresql://h/db", "--port", "9000", "--insecure-no-auth"]
    )
    assert (args.host, args.port, args.pool_size) == ("127.0.0.1", 9000, 10)
