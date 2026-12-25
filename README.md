# tamper-evident-audit

A centralised, tamper-evident audit log for distributed systems.

Services send structured audit events ("who did what, to which resource, when, and with
what outcome") to one audit service. The service stores them in an append-only,
hash-chained log in PostgreSQL, so any later edit, deletion or reordering of past events
can be detected.

> **Status:** early development. The roadmap below shows what exists and what is next.

## Goals

- **One place for audit events** from many services, with one shared event schema.
- **Tamper evidence:** every event is linked to the previous one by a SHA-256 hash over
  its canonical JSON form (RFC 8785), so the chain can be verified end to end.
- **No lost events:** senders write events to a local transactional outbox in the same
  database transaction as the business change, and a relay delivers them at least once.
- **Privacy by default:** secrets and personal data are masked before they leave the
  sender.
- **Independent proof:** signed checkpoints of the chain head, optionally published to an
  external witness, so even the database owner cannot rewrite history unnoticed.
- **Plays well with others:** forwarding to a SIEM, retention and archiving, metrics.

## Architecture (planned)

```
 ┌───────────┐   same DB tx    ┌────────────┐   relay (at-least-once)
 │ service A │ ──────────────▶ │ outbox (A) │ ───────────────────────┐
 └───────────┘                 └────────────┘                        ▼
 ┌───────────┐                 ┌────────────┐               ┌─────────────────┐
 │ service B │ ──────────────▶ │ outbox (B) │ ────────────▶ │  audit service  │
 └───────────┘                 └────────────┘               │  POST /v1/events│
                                                            └────────┬────────┘
                                                                     ▼
                                       ┌──────────────────────────────────────────┐
                                       │ PostgreSQL: append-only, hash-chained log│
                                       └──────┬──────────────┬──────────────┬─────┘
                                              ▼              ▼              ▼
                                       signed checkpoints  SIEM forward   archive
                                       (+ external witness)
```

## Event schema

Each event records who (`actor`) did what (`action`) to which `resource`, when
(`occurred_at`), with what `outcome`, and where (`context`), plus free-form `details`.

```python
from tamper_evident_audit import AuditEvent

event = AuditEvent.from_dict(
    {
        "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
        "occurred_at": "2024-01-31T12:00:00Z",
        "actor": {"type": "user", "id": "u-123"},
        "action": "document.delete",
        "resource": {"type": "document", "id": "doc-42"},
        "outcome": "success",
        "context": {"source": "files-api"},
    }
)
event.to_dict()  # normalised, JSON-safe form
```

Invalid input raises `ValidationError` listing every problem. See
[docs/event-schema.md](docs/event-schema.md) for all fields and rules.

## Canonical JSON

Hashing needs one exact byte form per event. `canonicalize()` implements RFC 8785:
sorted keys, no whitespace, ECMAScript-style strings and numbers, UTF-8 output.

```python
from tamper_evident_audit import canonicalize

canonicalize(event.to_dict())  # bytes, identical for identical events
```

See [docs/canonical-json.md](docs/canonical-json.md).

## Hash chain

Each event gets a link holding its SHA-256 digest, its sequence number and the hash of
the previous link. Any change to past events breaks verification.

```python
from tamper_evident_audit import HashChain, verify_chain

chain = HashChain()
link = chain.append(event)  # ChainLink(sequence, prev_hash, event_digest, entry_hash)
verify_chain([(event, link)])  # raises ChainError at the first bad link
```

See [docs/hash-chain.md](docs/hash-chain.md). Test vectors for other implementations are
in [test-vectors/hash-chain-v1.json](test-vectors/hash-chain-v1.json).

## PostgreSQL storage

Events live in an append-only `audit_events` table. A trigger computes each chain link
inside the database (matching `HashChain` byte for byte), and `UPDATE`, `DELETE` and
`TRUNCATE` are rejected.

```bash
pip install 'tamper-evident-audit[postgres]'
python -m tamper_evident_audit.migrate --database-url postgresql://user:pass@host/db
```

```sql
INSERT INTO audit_events (canonical_event) VALUES ($1)
RETURNING sequence, prev_hash, event_digest, entry_hash;
```

See [docs/storage.md](docs/storage.md) for the table, the trigger rules and the
recommended database roles.

## Verifying the chain

The verifier recomputes every event digest and chain link, checks the stored text is
canonical and that the indexed query columns match each event. With a state file it
runs incrementally, checking only new entries after confirming the last verified one is
unchanged. Exit status is 0 when the log verifies, 1 when it does not.

```bash
python -m tamper_evident_audit.verify --database-url postgresql://reader@host/db \
    --state /secure/verify-state.json
# OK (incremental): verified 42 entries (sequences 121-162); head 162 9a7e…
```

It can also check a JSON Lines export of the read API (`--file`). See
[docs/verify.md](docs/verify.md).

## Signed checkpoints

A checkpoint is an Ed25519 signature over the log's head (`log_id`, `sequence`,
`entry_hash`, `issued_at`). Since each entry hash commits to all history before it, a
checkpoint kept outside the database lets anyone later prove that history was not
rewritten, even by someone who can recompute the whole chain.

```bash
pip install 'tamper-evident-audit[checkpoint,postgres]'
python -m tamper_evident_audit.checkpoint keygen --private-key signing.pem --public-key signing.pub.pem
python -m tamper_evident_audit.checkpoint create --key signing.pem --log-id audit-prod \
    --database-url postgresql://reader@host/db --output checkpoint.json
python -m tamper_evident_audit.checkpoint verify checkpoint.json --public-key signing.pub.pem \
    --database-url postgresql://reader@host/db
# OK: checkpoint of audit-prod at sequence 162 (issued …), signature valid; the log matches it
```

See [docs/checkpoints.md](docs/checkpoints.md).

To keep checkpoints out of reach of the database's owners, publish them to an
**external witness**: an append-only file on separate storage, or a witness server
(`serve-witness`). A witness refuses rollbacks and forks, and `check-witness` checks
every checkpoint it holds against the log:

```bash
python -m tamper_evident_audit.checkpoint publish checkpoint.json \
    --witness https://witness.example.org/v1/checkpoints --public-key signing.pub.pem
python -m tamper_evident_audit.checkpoint check-witness https://witness.example.org/v1/checkpoints \
    --public-key signing.pub.pem --log-id audit-prod --database-url postgresql://reader@host/db
# OK: all 37 witnessed checkpoints of audit-prod match the log
```

See [docs/witness.md](docs/witness.md).

## Forwarding to a SIEM

The forwarder copies new entries to syslog (UDP, TCP or TLS, RFC 5424) or an HTTP(S)
collector (JSON Lines or a JSON array). It checks every entry like the verifier before
sending it, never forwards a tampered one, keeps a cursor so restarts resume where they
stopped (at-least-once delivery), and connects only to destinations on an explicit
egress allowlist:

```bash
python -m tamper_evident_audit.forward --database-url postgresql://reader@host/db \
    --to tls://siem.example.org:6514 --allow siem.example.org:6514 \
    --state /var/lib/audit-forward/state.json --follow
```

See [docs/forward.md](docs/forward.md).

## Archiving

`archive export` copies old entries into self-verifying segment files (JSON Lines plus
a manifest with the segment's digest and its anchor and head links), checking every
entry first and only ever continuing the history the archive already holds.
`archive verify` checks a whole archive without the database:

```bash
python -m tamper_evident_audit.archive export --database-url postgresql://reader@host/db \
    --out /archive/audit-prod --recorded-before 2025-01-01T00:00:00Z
python -m tamper_evident_audit.archive verify /archive/audit-prod
# OK: 5 segments, 500000 entries (sequences 1-500000); head 500000 7c2e…
```

The chain verifier accepts `--archive DIR`: it verifies the archive, then verifies the
log from the archive's head, so the log stays checkable once its prefix lives only in
the archive. Removing archived entries from the database (partitioning and retention) is
next. See [docs/archive.md](docs/archive.md).

## Audit service

The service accepts events at `POST /v1/events` and appends them to the PostgreSQL log.

```bash
pip install 'tamper-evident-audit[service]'
python -m tamper_evident_audit.service --database-url postgresql://user:pass@host/db \
    --oidc-issuer https://idp.example.internal/realms/main --oidc-audience audit-service
```

A new event gets `201` with its chain link. Senders choose `event_id`, so retries are
safe: resending the same event gets `200` with the original link, while different
content under a used `event_id` gets `409`. Invalid events get `422` listing every
problem, as RFC 9457 problem details. See [docs/service.md](docs/service.md).

Readers search the log with `GET /v1/events` (filters on actor, action, resource,
outcome, source, tenant and time range; keyset pagination with an opaque cursor) and
fetch one event with `GET /v1/events/{event_id}`. Each result carries its chain link, so
a reader can check it. See [docs/read-api.md](docs/read-api.md).

```bash
curl -sS -H "authorization: Bearer $TOKEN" \
    'https://audit.example.internal/v1/events?actor_id=u-123&occurred_from=2024-01-01T00:00:00Z&limit=100'
```

## Authentication

Callers present OIDC / OAuth 2.0 JWT access tokens from your identity provider as
bearer tokens. The service finds the provider's signing keys through OIDC discovery,
accepts only asymmetric signatures, checks issuer, audience and expiry, and requires
the `audit.write` scope to send events and `audit.read` to read them. Senders
get tokens with the client credentials grant:

```python
from tamper_evident_audit.oauth import ClientCredentials

token = ClientCredentials(
    token_url, client_id="files-api", client_secret=secret, scope="audit.write"
)
audit = AuditClient("https://audit.example.internal", source="files-api", token=token)
```

See [docs/auth.md](docs/auth.md).

## Sending events

`AuditClient.emit()` builds, validates and sends one event, retrying transient failures
with backoff (safe, because every retry reuses the same `event_id`). It needs only the
standard library.

```python
from tamper_evident_audit.client import AuditClient

audit = AuditClient("https://audit.example.internal", source="files-api")
receipt = audit.emit(
    "document.delete",
    actor={"type": "user", "id": "u-123"},
    resource={"type": "document", "id": "doc-42"},
)
receipt.link  # the event's place in the chain, checked against what was sent
```

Rejected events raise `EventRejected`; exhausted retries raise `DeliveryFailed`. See
[docs/client.md](docs/client.md).

## Transactional outbox

To never lose an event, write it to an `audit_outbox` table in your own database, in the
same transaction as the business change, and let a relay deliver it (at least once; the
service stores it once).

```python
from tamper_evident_audit.outbox import Outbox

outbox = Outbox(source="files-api")
with conn.transaction():  # a psycopg connection to your database
    conn.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
    outbox.record(conn, "document.delete", actor=actor, resource={"type": "document", "id": doc_id})
```

```bash
python -m tamper_evident_audit.outbox --database-url postgresql://... install
python -m tamper_evident_audit.outbox --database-url postgresql://... \
    relay --service-url https://audit.example.internal
```

See [docs/outbox.md](docs/outbox.md).

## Masking

Because the log can never be edited, secrets and personal data are masked in `details`
**on the sender**, before the event is hashed, enqueued or sent. This is on by default
in `AuditClient` and `Outbox`.

```python
from tamper_evident_audit import Masker

Masker().mask({"password": "hunter2", "note": "mail bob@example.com"})
# {"password": "[REDACTED]", "note": "mail [REDACTED:email]"}
```

Values under secret keys (`password`, `api_key`, `Authorization`, ...) and personal-data
keys (`email`, `phone`, `date_of_birth`, ...) are redacted. JWTs, bearer credentials,
private keys, URL passwords, email addresses and card numbers are masked inside any
string. With a `pseudonym_key`, personal values become stable HMAC pseudonyms instead,
so events can still be correlated. See [docs/masking.md](docs/masking.md).

## Project layout

```
src/tamper_evident_audit/   core library: event schema, canonical JSON, hash chain,
                            PostgreSQL migrations (sql/) and the migration runner
  client.py                 sender library: AuditClient.emit()
  masking.py                masking of secrets and personal data in details
  oauth.py                  sender access tokens (OAuth 2.0 client credentials)
  outbox/                   sender-side transactional outbox and relay
  service/                  HTTP intake service (POST /v1/events), event stores and
                            JWT bearer authentication (auth.py)
  verify/                   chain verifier CLI (full and incremental)
  checkpoint/               Ed25519-signed checkpoints of the chain head, file / HTTP
                            witnesses and the witness server (and CLI)
  forward/                  SIEM forwarder (syslog / HTTP) with an egress allowlist
  archive/                  export and verification of archive segment files
tests/                      unit tests
test-vectors/               published hash chain and checkpoint test vectors
docs/                       design notes
```

## Development

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync            # create .venv with dev dependencies
uv run pytest      # run tests
uv run ruff check  # lint
uv run ruff format # format
```

PostgreSQL tests are skipped unless `TEA_TEST_DATABASE_URL` points at a scratch
database; see [docs/storage.md](docs/storage.md#running-the-postgresql-tests).

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## License

[MIT](LICENSE)
