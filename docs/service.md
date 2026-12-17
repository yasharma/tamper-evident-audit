# Audit service: event intake

The audit service accepts events over HTTP and appends them to the PostgreSQL log
described in [storage.md](storage.md).

## Running it

```bash
pip install 'tamper-evident-audit[service]'
python -m tamper_evident_audit.migrate --database-url postgresql://owner@db/audit
python -m tamper_evident_audit.service --database-url postgresql://writer@db/audit \
    --oidc-issuer https://idp.example.internal/realms/main --oidc-audience audit-service \
    --host 0.0.0.0 --port 8080 --pool-size 10
```

`--database-url` defaults to `$DATABASE_URL`. The service's database role needs only
`INSERT` and `SELECT` on `audit_events`. The listener speaks plain HTTP; put it behind
a TLS-terminating proxy.

Callers authenticate with OIDC / JWT bearer tokens; sending events needs the
`audit.write` scope. See [auth.md](auth.md) for the options, the checks and the
`--insecure-no-auth` switch for local testing.

The same service also serves the log back to readers (`audit.read` scope); see
[read-api.md](read-api.md).

To embed it in your own ASGI setup, build the app around any store:

```python
from tamper_evident_audit.service import (
    JWTAuthenticator,
    MemoryEventStore,
    RemoteJWKS,
    create_app,
)

issuer = "https://idp.example.internal/realms/main"
auth = JWTAuthenticator(issuer=issuer, audience="audit-service", keys=RemoteJWKS(issuer=issuer))
app = create_app(MemoryEventStore(), authenticator=auth)  # in-memory: tests and demos only
```

`authenticator` is required; pass `None` to turn authentication off.
`tamper_evident_audit.service.postgres.create_postgres_app(url, authenticator=...)`
returns the PostgreSQL-backed app with a connection pool tied to the app's lifespan.

## `POST /v1/events`

The body is one event as JSON (`Content-Type: application/json`, or any
`application/*+json`), in the shape described in [event-schema.md](event-schema.md).

```bash
curl -sS http://localhost:8080/v1/events -H "authorization: Bearer $TOKEN" \
    -H 'content-type: application/json' -d '{
  "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
  "occurred_at": "2024-01-31T12:00:00Z",
  "actor": {"type": "user", "id": "u-123"},
  "action": "document.delete",
  "resource": {"type": "document", "id": "doc-42"},
  "outcome": "success",
  "context": {"source": "files-api"}
}'
```

A stored event is answered with its chain link:

```json
{
  "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
  "sequence": 1,
  "prev_hash": "0000…0000",
  "event_digest": "…",
  "entry_hash": "…"
}
```

| status | meaning |
|---|---|
| `201 Created` | the event was appended to the chain |
| `200 OK` | this exact event was already stored; the body holds its existing link |
| `400 Bad Request` | the body is not one well-formed JSON document, or a malformed `Authorization` header |
| `401 Unauthorized` | no valid bearer token ([auth.md](auth.md)) |
| `403 Forbidden` | the token lacks the `audit.write` scope |
| `409 Conflict` | the `event_id` is already used by an event with different content |
| `413 Content Too Large` | the body exceeds 64 KiB |
| `415 Unsupported Media Type` | the body is not declared as JSON |
| `422 Unprocessable Content` | the event does not match the schema |
| `503 Service Unavailable` | the store failed, or the token signing keys cannot be loaded; nothing was stored, retry later |

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details
(`application/problem+json`). A `422` lists every problem at once:

```json
{
  "type": "about:blank",
  "title": "Invalid audit event",
  "status": 422,
  "detail": "the event does not match the schema",
  "errors": [
    {"path": "action", "message": "must match ..."},
    {"path": "actor.id", "message": "is required"}
  ]
}
```

## Idempotency

The sender chooses `event_id`, so a delivery can be retried safely until it gets a
`2xx` answer:

- The service validates and normalises the event, then computes its canonical JSON
  (RFC 8785). Two submissions are "the same event" when those canonical forms are
  byte-identical, so cosmetic differences on the wire (key order, whitespace, UUID
  case, an equivalent timestamp offset) do not matter.
- A repeat of a stored event gets `200` with the original link; the chain is unchanged.
- A different event under a used `event_id` gets `409` and is not stored. This catches
  sender bugs, and stops anyone from "replacing" a recorded event by reusing its id.

In PostgreSQL this is `INSERT ... ON CONFLICT (event_id) DO NOTHING` followed, when
nothing was inserted, by a read of the stored row. The chain trigger serialises
writers, so concurrent duplicates also resolve to exactly one stored row.

## Strict input

So that the stored bytes have one meaning, the service rejects with `400` rather than
guessing: duplicate keys in any object, `NaN` / `Infinity`, invalid UTF-8, trailing
data after the document, and nesting too deep to parse. Strings containing U+0000 are
rejected with `422` because PostgreSQL cannot store them.
