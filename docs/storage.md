# PostgreSQL storage

Events are stored in one append-only table, `audit_events`, created by the SQL
migrations shipped in the package (`src/tamper_evident_audit/sql/`). PostgreSQL 11 or
later is required (for the built-in `sha256()` function); tests run on PostgreSQL 16.

## Applying migrations

Install the `postgres` extra (it pulls in [psycopg](https://www.psycopg.org/) 3), then:

```bash
python -m tamper_evident_audit.migrate --database-url postgresql://user:pass@host/db
python -m tamper_evident_audit.migrate --status   # uses $DATABASE_URL if no --database-url
```

or from Python:

```python
import psycopg
from tamper_evident_audit.migrate import apply_migrations

with psycopg.connect(url) as conn:
    apply_migrations(conn)  # returns the migrations it applied
```

- Applied migrations are recorded in `audit_schema_migrations` with a SHA-256 checksum.
  If a migration file changes after it was applied, or the database has a migration the
  package does not know, migrating stops with `MigrationError`.
- All pending migrations run in **one transaction** under an advisory lock: concurrent
  runs wait for each other and a failure leaves the database unchanged.
- Table names are unqualified, so the log is created in the first schema on the
  connection's `search_path`. To use a dedicated schema, set `search_path` first
  (e.g. `options="-c search_path=audit"`).

## Writing events

A writer inserts only the canonical JSON of a validated event:

```python
from tamper_evident_audit import canonicalize

row = conn.execute(
    "INSERT INTO audit_events (canonical_event) VALUES (%s) "
    "RETURNING sequence, prev_hash, event_digest, entry_hash",
    (canonicalize(event.to_dict()).decode(),),
).fetchone()
```

A `BEFORE INSERT` trigger then, inside the database:

1. takes a transaction-scoped advisory lock, so writers are serialised and the chain
   has no gaps or forks;
2. reads the current head (the row with the highest `sequence`, or the genesis hash);
3. computes `event_digest` and `entry_hash` exactly as described in
   [hash-chain.md](hash-chain.md), so database links match `HashChain` and the
   published test vectors;
4. fills the query columns (`event_id`, `occurred_at`, `actor_type`, `actor_id`,
   `action`, `resource_type`, `resource_id`, `outcome`, `source`, `tenant_id`) from the
   event, and `recorded_at` from the database clock.

A writer may also pass `sequence`, `prev_hash`, `event_digest` and `entry_hash` it
computed itself; the insert fails with `check_violation` if any differs from what the
database computes. Values passed for the query columns are ignored and replaced.

Other behaviour worth knowing:

- `event_id` is unique. A retried event fails with `unique_violation`, or is skipped
  with `INSERT ... ON CONFLICT (event_id) DO NOTHING`; either way the chain is not
  affected. The intake API builds idempotency on this; see
  [service.md](service.md#idempotency).
- Writers should use `READ COMMITTED` (PostgreSQL's default). Under `REPEATABLE READ`
  or `SERIALIZABLE` a writer that waited on the lock may compute a stale head; the insert
  then fails with a key violation and can simply be retried.
- `canonical_event` must be the canonical JSON produced by this library. The database
  checks it is a JSON object with the required fields but cannot check it is canonical;
  the chain verifier recomputes every digest from the stored event and will flag one
  that is not.
- PostgreSQL `jsonb` cannot hold the character U+0000, so an event containing it in
  `details` is rejected on insert.

## Table columns

| column | meaning |
|---|---|
| `sequence` | position in the chain, from 1 (primary key) |
| `event_id` | sender-chosen UUID (unique) |
| `occurred_at` | when the action happened, per the sender |
| `recorded_at` | when the database stored the row (not covered by the hash chain) |
| `actor_type`, `actor_id`, `action`, `resource_type`, `resource_id`, `outcome`, `source`, `tenant_id` | copied from the event for indexed queries |
| `canonical_event` | the exact canonical JSON text that was hashed |
| `event` | the same event as `jsonb` (generated column) for ad-hoc queries |
| `prev_hash`, `event_digest`, `entry_hash` | the chain link |

## Append-only enforcement

- `UPDATE` and `DELETE` are rejected by a row trigger and `TRUNCATE` by a statement
  trigger, all with SQLSTATE `42501` (`insufficient_privilege`).
- `UPDATE`, `DELETE` and `TRUNCATE` are revoked from `PUBLIC`.

Triggers stop mistakes and ordinary roles, but the table owner or a superuser can
disable or drop them. Recommended setup:

- run migrations as a dedicated owner role that applications never use;
- give the audit service a role with only `INSERT` and `SELECT` on `audit_events`
  (and `USAGE` on its schema);
- rely on the hash chain, and on signed checkpoints and an external witness (later
  roadmap steps), to *detect* changes made by anyone who bypasses the triggers.

## Running the PostgreSQL tests

The storage tests are skipped unless `TEA_TEST_DATABASE_URL` is set. Each test creates
and drops its own schema, so any scratch database works:

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:16
TEA_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres uv run pytest
```

CI runs them against a PostgreSQL 16 service container.
