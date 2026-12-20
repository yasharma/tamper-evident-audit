# Chain verifier

`python -m tamper_evident_audit.verify` checks the stored log end to end: every event,
every chain link, and the query columns searches rely on. It runs against the
PostgreSQL table or against a JSON Lines export of the read API.

```bash
pip install 'tamper-evident-audit[postgres]'

# full verification, from sequence 1
python -m tamper_evident_audit.verify --database-url postgresql://reader@host/db

# incremental: verify only what is new since the last successful run
python -m tamper_evident_audit.verify --database-url ... --state /secure/verify-state.json
```

```
OK (full): verified 120 entries (sequences 1-120); head 120 4f1c…
FAILED (full): link 57: event_digest does not match the event; 56 entries verified before it
```

| exit status | meaning |
|---|---|
| `0` | the log verified |
| `1` | verification found a problem (the first one is printed) |
| `2` | usage error, unreadable input or state file, or database error |

Options:

| option | meaning |
|---|---|
| `--database-url URL` | database to read (default `$DATABASE_URL`); needs only `SELECT` on `audit_events` |
| `--file PATH` | verify a JSON Lines export instead (`-` for stdin) |
| `--state PATH` | state file for incremental runs (created on first success) |
| `--full` | verify from genesis even when the state file holds a link |
| `--batch-size N` | rows per database query (default 1000) |
| `--json` | print the report as one JSON object |

The database session is set read-only, and rows are read in keyset-paged batches, so a
long run does not hold a transaction open. Entries appended while a run is in progress
are left for the next run: each run verifies up to the head it saw when it started.

## What is checked

For each entry, in sequence order:

1. the stored event is a valid event and, in the database, its `canonical_event` text
   is exactly the RFC 8785 canonical form ([canonical-json.md](canonical-json.md));
2. the query columns (`event_id`, `occurred_at`, `actor_type`, `actor_id`, `action`,
   `resource_type`, `resource_id`, `outcome`, `source`, `tenant_id`) equal the values in
   the event. They are not part of the hash chain, but searches use them, so an edited
   column could hide an event from a reader;
3. the sequence number is the next one, `prev_hash` is the previous `entry_hash`, and
   `event_digest` and `entry_hash` recompute correctly ([hash-chain.md](hash-chain.md));
4. the last verified entry is the log's head (no entries missing at the end).

Verification stops at the first problem. `recorded_at` is informational and not checked.

## Incremental runs

With `--state`, a successful run saves the head link it verified:

```json
{
  "format": "tamper-evident-audit/verify-state/v1",
  "head": {"sequence": 120, "prev_hash": "…", "event_digest": "…", "entry_hash": "…"},
  "verified_at": "2026-01-31T12:00:00Z"
}
```

The next run first checks that the entry at that sequence still exists, has exactly
that link and still matches its event, then verifies only the entries after it. So:

- a gap, edit or reorder in new entries is found as in a full run;
- deleting the tail back past the saved head is reported ("log ends at sequence …");
- rewriting history and recomputing every later link, which a chain check alone cannot
  notice, is reported if it touches the saved entry, because its link no longer matches.

`--full` re-verifies everything from genesis and still compares the saved link, which is
worth doing now and then (e.g. weekly) since incremental runs do not re-read older
entries. A failed run never updates the state file; an empty log does not create one.

The state file is what an incremental run trusts, so keep it somewhere the database's
owners cannot write: a separate host, a different account, or write-once storage.
[Signed checkpoints](checkpoints.md) give a sturdier anchor, and an external witness (a
later roadmap step) sturdier still.

## Verifying an export

`--file` reads one read API result object per line ([read-api.md](read-api.md)): the
`event` plus `sequence`, `prev_hash`, `event_digest` and `entry_hash`. Lines are checked
in file order, so the file must start at sequence 1 (or include the saved entry of an
incremental run) and be in ascending order:

```bash
# one page, oldest first; repeat with ?cursor=… and append for the whole log
curl -sS -H "authorization: Bearer $TOKEN" \
    'https://audit.example.internal/v1/events?limit=500' | jq -c '.events[]' >> log.jsonl
python -m tamper_evident_audit.verify --file log.jsonl
```

An export has no query columns, so step 2 above does not apply to it.

## From Python

```python
import psycopg
from tamper_evident_audit.verify import verify_source
from tamper_evident_audit.verify.sources import PostgresSource
from tamper_evident_audit.verify.state import load_state, save_state

with psycopg.connect(url, autocommit=True) as conn:
    report = verify_source(PostgresSource(conn), trusted=load_state(path))
if report.ok and report.head:
    save_state(path, report.head)
else:
    print(report.error)  # ChainError with .sequence and .message
```

Any object with `head_sequence()`, `entry_at(sequence)` and `entries(after, upto)` can
serve as a source (see `EntrySource`).
