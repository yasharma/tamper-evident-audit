"""The audit service against PostgreSQL. Skipped unless ``TEA_TEST_DATABASE_URL`` is set."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any

import pytest

from tamper_evident_audit import ChainLink, verify_chain
from tamper_evident_audit.service import IdempotencyConflict
from tamper_evident_audit.service.intake import parse_event
from tamper_evident_audit.service.postgres import PostgresEventStore, create_postgres_app

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("psycopg_pool")
from psycopg.conninfo import make_conninfo  # noqa: E402
from psycopg_pool import AsyncConnectionPool  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

URL = "/v1/events"


def make_event(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": "2024-05-01T08:30:00Z",
        "actor": {"type": "user", "id": "u-9"},
        "action": "invoice.approve",
        "resource": {"type": "invoice", "id": "inv-3"},
        "outcome": "success",
        "context": {"source": "billing-api", "tenant_id": "t-1"},
        "details": {"amount": 12.5, "note": "ünïcödé"},
    }
    data.update(overrides)
    return data


@pytest.fixture
def conninfo(pg_url: str, pg_schema: str, db: Any) -> str:
    """Connection string for the migrated test schema (``db`` applies the migrations)."""
    return make_conninfo(pg_url, options=f"-c search_path={pg_schema}")


@pytest.fixture
def client(conninfo: str) -> Iterator[TestClient]:
    with TestClient(create_postgres_app(conninfo, authenticator=None, max_size=2)) as test_client:
        yield test_client


@asynccontextmanager
async def open_store(conninfo: str, size: int) -> AsyncIterator[PostgresEventStore]:
    async with AsyncConnectionPool(conninfo, min_size=size, max_size=size, open=False) as pool:
        yield PostgresEventStore(pool)


def stored_chain(db: Any) -> list[tuple[dict[str, Any], ChainLink]]:
    rows = db.execute(
        b"SELECT canonical_event, sequence, prev_hash, event_digest, entry_hash "
        b"FROM audit_events ORDER BY sequence"
    ).fetchall()
    return [(json.loads(row[0]), ChainLink(*row[1:])) for row in rows]


def test_post_stores_and_chains(client: TestClient, db: Any) -> None:
    first = client.post(URL, json=make_event())
    second = client.post(URL, json=make_event())
    assert (first.status_code, second.status_code) == (201, 201)
    chain = stored_chain(db)
    verify_chain(chain)
    assert [link.to_dict() for _, link in chain] == [
        {k: v for k, v in r.json().items() if k != "event_id"} for r in (first, second)
    ]


def test_retry_returns_existing_link(client: TestClient, db: Any) -> None:
    event = make_event()
    created = client.post(URL, json=event)
    replay = client.post(URL, json=dict(event, event_id=event["event_id"].upper()))
    assert (created.status_code, replay.status_code) == (201, 200)
    assert replay.json() == created.json()
    assert len(stored_chain(db)) == 1


def test_conflicting_content_is_409(client: TestClient, db: Any) -> None:
    event = make_event()
    assert client.post(URL, json=event).status_code == 201
    assert client.post(URL, json=dict(event, outcome="denied")).status_code == 409
    assert len(stored_chain(db)) == 1


def test_concurrent_duplicates_store_once(conninfo: str, db: Any) -> None:
    parsed = parse_event(json.dumps(make_event()).encode())

    async def run() -> list[bool]:
        async with open_store(conninfo, 4) as store:
            results = await asyncio.gather(
                *(store.append(parsed.event_id, parsed.canonical) for _ in range(8))
            )
        assert len({r.link for r in results}) == 1
        return [r.created for r in results]

    assert sorted(asyncio.run(run())) == [False] * 7 + [True]
    assert len(stored_chain(db)) == 1


def test_concurrent_distinct_events_form_one_chain(conninfo: str, db: Any) -> None:
    events = [parse_event(json.dumps(make_event()).encode()) for _ in range(20)]

    async def run() -> None:
        async with open_store(conninfo, 4) as store:
            await asyncio.gather(*(store.append(p.event_id, p.canonical) for p in events))

    asyncio.run(run())
    chain = stored_chain(db)
    assert len(chain) == 20
    verify_chain(chain)


def test_store_raises_conflict(conninfo: str, db: Any) -> None:
    event = make_event()
    original = parse_event(json.dumps(event).encode())
    changed = parse_event(json.dumps(dict(event, outcome="failure")).encode())

    async def run() -> None:
        async with open_store(conninfo, 1) as store:
            await store.append(original.event_id, original.canonical)
            with pytest.raises(IdempotencyConflict):
                await store.append(changed.event_id, changed.canonical)

    asyncio.run(run())


# ------------------------------------------------------------------------------ reading


def post_many(client: TestClient, count: int) -> list[dict[str, Any]]:
    events = [
        make_event(
            occurred_at=f"2024-05-01T08:{n:02d}:00Z",
            actor={"type": "user", "id": f"u-{n % 3}"},
            outcome="denied" if n % 4 == 0 else "success",
        )
        for n in range(count)
    ]
    for event in events:
        assert client.post(URL, json=event).status_code == 201
    return events


def test_read_api_lists_filters_and_pages(client: TestClient, db: Any) -> None:
    events = post_many(client, 12)
    items, params = [], {"limit": "5", "actor_id": "u-1"}
    while True:
        body = client.get(URL, params=params).json()
        items.extend(body["events"])
        if body["next_cursor"] is None:
            break
        params["cursor"] = body["next_cursor"]
    assert [i["event"]["event_id"] for i in items] == [
        e["event_id"] for n, e in enumerate(events) if n % 3 == 1
    ]
    chain = [
        (i["event"], ChainLink(i["sequence"], i["prev_hash"], i["event_digest"], i["entry_hash"]))
        for i in client.get(URL).json()["events"]
    ]
    assert chain == stored_chain(db)
    verify_chain(chain)


def test_read_api_time_range_and_descending_order(client: TestClient, db: Any) -> None:
    post_many(client, 12)
    response = client.get(
        URL,
        params={
            "occurred_from": "2024-05-01T10:03:00+02:00",
            "occurred_to": "2024-05-01T08:09:00Z",
            "outcome": "success",
            "order": "desc",
            "limit": "2",
        },
    )
    body = response.json()
    assert [i["sequence"] for i in body["events"]] == [8, 7]
    rest = client.get(
        URL,
        params={
            "occurred_from": "2024-05-01T10:03:00+02:00",
            "occurred_to": "2024-05-01T08:09:00Z",
            "outcome": "success",
            "order": "desc",
            "cursor": body["next_cursor"],
        },
    ).json()
    assert [i["sequence"] for i in rest["events"]] == [6, 4]
    assert rest["next_cursor"] is None


def test_read_api_gets_one_event(client: TestClient, db: Any) -> None:
    event = post_many(client, 2)[1]
    item = client.get(f"{URL}/{event['event_id']}").json()
    assert item["sequence"] == 2
    assert item["event"]["details"]["note"] == "ünïcödé"
    assert item["recorded_at"].endswith("Z")
    assert item == client.get(URL).json()["events"][1]
    assert client.get(f"{URL}/{uuid.uuid4()}").status_code == 404
