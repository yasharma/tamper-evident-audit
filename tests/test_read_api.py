"""Tests for the read API (``GET /v1/events``) and its query model, on the memory store."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from starlette.testclient import TestClient

from tamper_evident_audit import ChainLink, verify_chain
from tamper_evident_audit.canonical import canonicalize_str
from tamper_evident_audit.chain import event_digest
from tamper_evident_audit.service import (
    MAX_LIMIT,
    EventFilter,
    EventQuery,
    IntakeError,
    MemoryEventStore,
    Order,
    create_app,
    parse_query,
)
from tamper_evident_audit.service.query import decode_cursor, encode_cursor

URL = "/v1/events"


def make_event(n: int = 0, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": f"2024-05-01T08:{n:02d}:00Z",
        "actor": {"type": "user", "id": f"u-{n % 3}"},
        "action": "document.read" if n % 2 else "document.update",
        "resource": {"type": "document", "id": f"doc-{n % 4}"},
        "outcome": "success" if n % 5 else "denied",
        "context": {"source": "files-api", "tenant_id": f"t-{n % 2}"},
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


@pytest.fixture
def events(client: TestClient) -> list[dict[str, Any]]:
    """Twenty stored events; ``n`` is also the minute of ``occurred_at``."""
    sent = [make_event(n) for n in range(20)]
    for event in sent:
        assert client.post(URL, json=event).status_code == 201
    return sent


def sequences(response: Any) -> list[int]:
    assert response.status_code == 200, response.text
    return [item["sequence"] for item in response.json()["events"]]


def read_all(client: TestClient, **params: Any) -> list[dict[str, Any]]:
    """Follow ``next_cursor`` to the end and return every item."""
    items: list[dict[str, Any]] = []
    while True:
        response = client.get(URL, params=params)
        assert response.status_code == 200, response.text
        body = response.json()
        items.extend(body["events"])
        if body["next_cursor"] is None:
            return items
        params = {**params, "cursor": body["next_cursor"]}


# ------------------------------------------------------------------------------- HTTP


def test_list_returns_verifiable_events(client: TestClient, events: list[dict[str, Any]]) -> None:
    response = client.get(URL)
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["next_cursor"] is None
    items = body["events"]
    assert [i["event"]["event_id"] for i in items] == [e["event_id"] for e in events]
    chain = [
        (i["event"], ChainLink(i["sequence"], i["prev_hash"], i["event_digest"], i["entry_hash"]))
        for i in items
    ]
    verify_chain(chain)
    for item in items:
        assert event_digest(item["event"]) == item["event_digest"]
        assert datetime.fromisoformat(item["recorded_at"]).tzinfo is not None


def test_empty_log(client: TestClient) -> None:
    assert client.get(URL).json() == {"events": [], "next_cursor": None}


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"actor_type": "user", "actor_id": "u-1"}, [n for n in range(20) if n % 3 == 1]),
        ({"action": "document.read"}, [n for n in range(20) if n % 2]),
        ({"resource_type": "document", "resource_id": "doc-2"}, [2, 6, 10, 14, 18]),
        ({"outcome": "denied"}, [0, 5, 10, 15]),
        ({"source": "files-api", "tenant_id": "t-0"}, list(range(0, 20, 2))),
        ({"source": "other-api"}, []),
        (
            {"occurred_from": "2024-05-01T08:05:00Z", "occurred_to": "2024-05-01T08:08:00Z"},
            [5, 6, 7],
        ),
        ({"occurred_from": "2024-05-01T10:17:00+02:00"}, [17, 18, 19]),
        ({"occurred_to": "2024-05-01T08:00:00.000001z"}, [0]),
        ({"action": "document.update", "outcome": "denied"}, [0, 10]),
    ],
)
def test_filters(
    client: TestClient, events: list[dict[str, Any]], params: dict[str, str], expected: list[int]
) -> None:
    found = [i["event"]["event_id"] for i in read_all(client, **params)]
    assert found == [events[n]["event_id"] for n in expected]


def test_pagination_walks_every_event_once(
    client: TestClient, events: list[dict[str, Any]]
) -> None:
    first = client.get(URL, params={"limit": 7}).json()
    assert len(first["events"]) == 7 and first["next_cursor"]
    assert [i["sequence"] for i in read_all(client, limit=7)] == list(range(1, 21))
    # A page that ends exactly at the last event says so.
    assert client.get(URL, params={"limit": 20}).json()["next_cursor"] is None


def test_descending_order_and_pagination(client: TestClient, events: list[dict[str, Any]]) -> None:
    assert sequences(client.get(URL, params={"order": "desc", "limit": 3})) == [20, 19, 18]
    found = read_all(client, order="desc", limit=4, outcome="success")
    assert [i["sequence"] for i in found] == [n + 1 for n in reversed(range(20)) if n % 5]


def test_new_events_do_not_shift_pages(client: TestClient, events: list[dict[str, Any]]) -> None:
    page = client.get(URL, params={"limit": 10}).json()
    assert client.post(URL, json=make_event(30)).status_code == 201
    rest = client.get(URL, params={"limit": 50, "cursor": page["next_cursor"]})
    assert sequences(rest) == list(range(11, 22))


def test_cursor_is_bound_to_filters_and_order(
    client: TestClient, events: list[dict[str, Any]]
) -> None:
    cursor = client.get(URL, params={"limit": 2, "outcome": "success"}).json()["next_cursor"]
    ok = client.get(URL, params={"limit": 2, "outcome": "success", "cursor": cursor})
    assert sequences(ok) == [4, 5]
    for params in ({"outcome": "denied"}, {"outcome": "success", "order": "desc"}, {}):
        response = client.get(URL, params={**params, "cursor": cursor})
        assert response.status_code == 400
        assert response.json()["errors"][0]["path"] == "cursor"


@pytest.mark.parametrize(
    ("query", "path"),
    [
        ("actor=u-1", "actor"),
        ("action=a&action=b", "action"),
        ("outcome=maybe", "outcome"),
        ("actor_type=robot", "actor_type"),
        ("actor_id=", "actor_id"),
        (f"resource_id={'x' * 257}", "resource_id"),
        ("occurred_from=2024-05-01", "occurred_from"),
        ("occurred_from=2024-05-01T08:00:00", "occurred_from"),
        ("occurred_to=2024-02-30T08:00:00Z", "occurred_to"),
        ("order=newest", "order"),
        ("limit=0", "limit"),
        (f"limit={MAX_LIMIT + 1}", "limit"),
        ("limit=-1", "limit"),
        ("cursor=not-a-cursor", "cursor"),
        ("cursor=e30", "cursor"),
    ],
)
def test_bad_parameters_are_400(client: TestClient, query: str, path: str) -> None:
    response = client.get(f"{URL}?{query}")
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/problem+json")
    assert [e["path"] for e in response.json()["errors"]] == [path]


def test_every_bad_parameter_is_listed(client: TestClient) -> None:
    response = client.get(URL, params={"outcome": "x", "limit": "x", "colour": "red"})
    assert sorted(e["path"] for e in response.json()["errors"]) == ["colour", "limit", "outcome"]


def test_get_one_event(client: TestClient, events: list[dict[str, Any]]) -> None:
    event_id = events[3]["event_id"]
    response = client.get(f"{URL}/{event_id.upper()}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    item = response.json()
    assert item["sequence"] == 4
    assert item["event"]["event_id"] == event_id
    assert item == client.get(URL, params={"limit": 4}).json()["events"][3]


def test_get_unknown_or_malformed_id(client: TestClient) -> None:
    assert client.get(f"{URL}/{uuid.uuid4()}").status_code == 404
    response = client.get(f"{URL}/not-a-uuid")
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/problem+json")


def test_read_store_failure_is_503(caplog: pytest.LogCaptureFixture) -> None:
    class BrokenStore(MemoryEventStore):
        async def search(self, query: EventQuery) -> Any:
            raise OSError("database is down")

        async def get(self, event_id: str) -> Any:
            raise OSError("database is down")

    with TestClient(create_app(BrokenStore(), authenticator=None)) as client:
        assert client.get(URL).status_code == 503
        assert client.get(f"{URL}/{uuid.uuid4()}").status_code == 503
    assert "database is down" in caplog.text


# ------------------------------------------------------------------------ query model


def test_parse_query_defaults_and_values() -> None:
    assert parse_query([]) == EventQuery()
    query = parse_query(
        [("actor_id", "u-1"), ("occurred_from", "2024-05-01T10:00:00+02:00"), ("order", "desc")]
    )
    assert query.filter.actor_id == "u-1"
    assert query.filter.occurred_from == datetime(2024, 5, 1, 8, tzinfo=UTC)
    assert query.order is Order.DESC and query.after is None


def test_parse_query_errors_are_intake_errors() -> None:
    with pytest.raises(IntakeError) as info:
        parse_query([("limit", "1000"), ("source", "a\x00b")])
    assert info.value.status == 400
    assert [e.path for e in info.value.errors] == ["source", "limit"]


def test_cursor_round_trip() -> None:
    query = EventQuery(EventFilter(action="a.b"), order=Order.DESC, limit=5)
    cursor = encode_cursor(query, 42)
    assert decode_cursor(cursor, query.filter, Order.DESC) == 42
    with pytest.raises(ValueError, match="different"):
        decode_cursor(cursor, EventFilter(action="a.c"), Order.DESC)


def test_filter_fingerprint_ignores_timezone_spelling() -> None:
    utc = EventFilter(occurred_from=datetime(2024, 5, 1, 8, tzinfo=UTC))
    plus_two = EventFilter(
        occurred_from=datetime(2024, 5, 1, 10, tzinfo=timezone(timedelta(hours=2)))
    )
    assert utc.fingerprint() == plus_two.fingerprint()
    assert utc.fingerprint() != EventFilter().fingerprint()


def test_query_model_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        EventFilter(occurred_from=datetime(2024, 5, 1))
    with pytest.raises(ValueError):
        EventQuery(limit=0)
    with pytest.raises(ValueError):
        EventQuery(after=-1)


def test_postgres_search_sql_binds_every_value() -> None:
    pytest.importorskip("psycopg")
    from tamper_evident_audit.service.postgres import search_sql

    query = parse_query(
        [("actor_id", "x' OR '1'='1"), ("occurred_to", "2024-01-01T00:00:00Z"), ("order", "desc")]
    )
    statement, params = search_sql(EventQuery(query.filter, Order.DESC, after=9, limit=3))
    text = statement.as_string(None)
    assert '"actor_id" = %s AND occurred_at < %s AND sequence < %s' in text
    assert text.endswith("ORDER BY sequence DESC LIMIT %s")
    assert "'1'='1" not in text
    assert params == ["x' OR '1'='1", datetime(2024, 1, 1, tzinfo=UTC), 9, 4]
    plain, plain_params = search_sql(EventQuery())
    assert "WHERE" not in plain.as_string(None) and plain_params == [51]


def test_filter_matches_normalised_events() -> None:
    doc = json.loads(canonicalize_str(make_event(7)))
    assert EventFilter(actor_id="u-1", tenant_id="t-1").matches(doc)
    assert not EventFilter(actor_id="u-2").matches(doc)
    assert not EventFilter(occurred_to=datetime(2024, 5, 1, 8, 7, tzinfo=UTC)).matches(doc)
