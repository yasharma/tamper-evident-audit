# Transactional outbox and relay

`AuditClient.emit()` sends an event while the caller waits. If the process crashes, or
the audit service is down for longer than the client's retries, the event is lost — and
if the business change committed, the log now misses it. The transactional outbox closes
that gap (`tamper_evident_audit.outbox`, needs the `postgres` extra).

```
 business tx ──▶ your table + audit_outbox ──(commit)──▶ relay ──▶ POST /v1/events
```

1. The sender writes the event into an `audit_outbox` table in its **own** PostgreSQL
   database, in the **same transaction** as the business change. Both commit or neither.
2. A relay process reads committed rows, sends them to the audit service, and deletes
   each row once the service has stored it.

## Set up

```bash
pip install 'tamper-evident-audit[postgres]'
python -m tamper_evident_audit.outbox --database-url postgresql://... install
```

or call `create_outbox_table(conn)` (idempotent) from your own migrations; the DDL is
also available as `OUTBOX_DDL`.

## Record events

```python
from tamper_evident_audit.outbox import Outbox

outbox = Outbox(source="files-api")

with conn.transaction():
    conn.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
    outbox.record(
        conn,
        "document.delete",
        actor={"type": "user", "id": "u-123"},
        resource={"type": "document", "id": doc_id},
    )
```

`record()` takes the same arguments as `emit()`, validates the event before touching
the database (raising `ValidationError`), stores its RFC 8785 canonical JSON, and returns
the `AuditEvent`. It never commits: the row becomes visible only when your transaction
does. `enqueue(conn, event)` does the same for a ready-made event.

`details` are [masked](masking.md) before the event is built, so secrets and personal
data never reach the outbox table either. `Outbox(masker=...)` takes a custom `Masker`,
or `None` to turn masking off.

Enqueuing the identical event twice is a no-op; a different event under a used
`event_id` raises `OutboxConflict`.

## Run the relay

```bash
python -m tamper_evident_audit.outbox --database-url postgresql://... \
    relay --service-url https://audit.example.internal
```

`DATABASE_URL` and `AUDIT_SERVICE_URL` work instead of the flags. `--batch-size`
(default 100) and `--poll-interval` (seconds, default 1) tune it. `SIGINT`/`SIGTERM`
stop it after the current pass. From Python:

```python
import psycopg
from tamper_evident_audit.client import AuditClient
from tamper_evident_audit.outbox import Relay

relay = Relay(AuditClient("https://audit.example.internal", max_attempts=2))
relay.run(lambda: psycopg.connect(dsn, autocommit=True), stop=stop_event)
# or one pass at a time:
stats = relay.run_once(conn)  # RelayStats(selected, delivered, retried, failed)
```

Each pass, in one transaction:

1. locks up to `batch_size` due rows, oldest first, with `FOR UPDATE SKIP LOCKED`, so
   several relays can share one outbox without sending the same row concurrently;
2. sends each row with `AuditClient.send()`;
3. applies the outcome:

| outcome | row |
|---|---|
| stored (`201`), or already stored (`200`) | deleted |
| `DeliveryFailed` (network error, `5xx`, `429`, …) | `attempts + 1`, `last_error` set, `next_attempt_at` pushed back; **the pass stops** — the service is struggling |
| `Unauthorized` (`401`, `403`, or no token could be obtained) | treated like `DeliveryFailed`: the relay's credentials need fixing, not the event |
| `EventRejected` (other `4xx`) or `InvalidReceipt` | `attempts + 1`, `last_error` set, `failed_at` set: parked |

A row that failed transiently for the *n*-th time waits a random time between half and
all of `min(max_retry_backoff, retry_backoff · 2ⁿ⁻¹)` seconds (defaults 1 s and 300 s).
Give the relay's client a small `max_attempts`, since its retries happen while the row is
locked.

Parked rows are skipped until an operator looks at `last_error`, fixes the cause and
runs `python -m tamper_evident_audit.outbox requeue` (or `requeue_failed(conn)`).

The relay reconnects after database errors (`OperationalError`, `InterfaceError`).

### Authentication

When the audit service requires tokens (see [auth.md](auth.md)), let the relay get
them with the OAuth 2.0 client credentials grant:

```bash
export AUDIT_CLIENT_SECRET=...   # only from the environment, never a flag
python -m tamper_evident_audit.outbox --database-url postgresql://... \
    relay --service-url https://audit.example.internal \
    --token-url https://idp.example.internal/oauth2/token --client-id files-api
```

`--token-url` / `AUDIT_TOKEN_URL` and `--client-id` / `AUDIT_CLIENT_ID` turn it on;
`--scope` (default `audit.write`) and `--audience` / `AUDIT_TOKEN_AUDIENCE` are
optional. From Python, pass `token=ClientCredentials(...)` to the relay's `AuditClient`.

## Guarantees

- **No lost events.** A committed business change has a committed outbox row, and a row
  is deleted only after the service returned a receipt the client verified.
- **At least once, stored once.** If the relay dies after the service stored an event but
  before the deletion committed, the next pass sends it again. The service deduplicates
  by `event_id` and returns the original link, so the log holds it once.
- **Roughly in order.** Rows are sent in insertion order, but a retried row may land
  after newer ones, and parallel relays interleave. The chain order is the order the
  service received events; `occurred_at` records when they happened.

## The table

| column | meaning |
|---|---|
| `id` | identity; insertion order |
| `event_id` | the event's UUID (unique) |
| `canonical_event` | RFC 8785 JSON of the validated event |
| `enqueued_at` | when the row was written |
| `attempts` | failed deliveries so far |
| `next_attempt_at` | when the row is next due |
| `last_error` | the latest failure (up to 2000 characters) |
| `failed_at` | set when parked |

The application role needs `INSERT` and `SELECT`; the relay role `SELECT`, `UPDATE`
and `DELETE`. The outbox is a sender-side queue, not part of the tamper-evident log.
