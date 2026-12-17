# Read API: search and fetch events

The audit service serves the log back to readers. Both endpoints need a bearer token
with the `audit.read` scope ([auth.md](auth.md)); a writer's `audit.write` token cannot
read. Responses carry `Cache-Control: no-store`.

## What an event looks like

Every result is the stored event plus its chain link:

```json
{
  "event": {
    "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
    "occurred_at": "2024-01-31T12:00:00.000000Z",
    "actor": {"type": "user", "id": "u-123"},
    "action": "document.delete",
    "resource": {"type": "document", "id": "doc-42"},
    "outcome": "success",
    "context": {"source": "files-api"},
    "schema_version": 1
  },
  "sequence": 17,
  "prev_hash": "…",
  "event_digest": "…",
  "entry_hash": "…",
  "recorded_at": "2024-01-31T12:00:00.153201Z"
}
```

`event` is the normalised event exactly as it was hashed. Canonicalising it again
(RFC 8785, [canonical-json.md](canonical-json.md)) gives back the same bytes, so a
reader can recompute `event_digest` and `entry_hash` and, across consecutive results,
check that each `prev_hash` is the previous `entry_hash` ([hash-chain.md](hash-chain.md)).
`recorded_at` is when the database stored the event; it is informational and not
covered by the chain.

## `GET /v1/events/{event_id}`

Returns one event (`200`), or `404` if no event has that id. A malformed id gets
`400`. The id is matched case-insensitively.

## `GET /v1/events`

Returns one page of events matching the filters, ordered by sequence number:

```json
{"events": [ ... ], "next_cursor": "eyJmIjoi..."}
```

### Filters

All filters are optional and combine with AND. Text filters are exact matches.

| parameter | matches |
|---|---|
| `actor_type` | `actor.type` (`user`, `service`, `system`, `anonymous`) |
| `actor_id` | `actor.id` |
| `action` | `action` |
| `resource_type` | `resource.type` |
| `resource_id` | `resource.id` |
| `outcome` | `outcome` (`success`, `failure`, `denied`, `unknown`) |
| `source` | `context.source` |
| `tenant_id` | `context.tenant_id` |
| `occurred_from` | `occurred_at` at or after this time (inclusive) |
| `occurred_to` | `occurred_at` before this time (exclusive) |

Times are RFC 3339 with a timezone, e.g. `2024-01-31T12:00:00Z` or
`2024-01-31T14:00:00+02:00`. In a URL, encode `+` as `%2B` (a bare `+` means a space).

### Order and pages

| parameter | meaning |
|---|---|
| `order` | `asc` (oldest first, the default) or `desc` (newest first) |
| `limit` | page size, 1–500 (default 50) |
| `cursor` | the `next_cursor` of the previous page |

`next_cursor` is `null` on the last page. To get the next page, repeat the request with
the same filters and order and add `cursor`. Cursors are opaque; they hold the last
sequence number seen, the order and a fingerprint of the filters, and a cursor used
with different filters or order is rejected with `400`.

Pagination is by sequence number (keyset), not by offset. Because the log is
append-only, events recorded while you page never shift or duplicate results: an
ascending walk simply picks them up at the end.

### Errors

Unknown parameters, repeated parameters and bad values get `400` with every problem
listed, as RFC 9457 problem details:

```json
{
  "type": "about:blank",
  "title": "Invalid query",
  "status": 400,
  "detail": "the query parameters are not valid",
  "errors": [
    {"path": "outcome", "message": "must be one of: denied, failure, success, unknown"},
    {"path": "colour", "message": "is not a known parameter"}
  ]
}
```

Unknown parameters are errors rather than ignored, so a typo such as `actor=` cannot
silently widen a search to the whole log. `401` / `403` are as for writing
([auth.md](auth.md)); `503` means the database could not be read.

## Scope and limits

- Any `audit.read` token can read every event, for every tenant. Restrict who gets the
  scope accordingly.
- In PostgreSQL each filter is a bound-parameter condition on a query column of
  `audit_events` ([storage.md](storage.md)), and results are ordered by the primary key.
  Actor, resource, action, tenant and `occurred_at` are indexed; `outcome` and `source`
  are not, so combine them with an indexed filter on large logs.

## From Python

The query model is usable without HTTP:

```python
from tamper_evident_audit.service import EventFilter, EventQuery, Order

# store: any EventStore, e.g. MemoryEventStore() or PostgresEventStore(pool)
page = await store.search(EventQuery(EventFilter(actor_id="u-123"), order=Order.DESC, limit=20))
for stored in page.events:
    print(stored.link.sequence, stored.to_dict()["event"]["action"])
```
