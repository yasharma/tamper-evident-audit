# Checkpoint witnesses

A [signed checkpoint](checkpoints.md) proves history only while it survives. If the
people who can rewrite the database can also delete checkpoint files, they can throw
away the ones that would expose a rewrite. A **witness** is a store run by someone else,
such as another team, another account or another organisation, that keeps every
checkpoint it gets and refuses ones that contradict what it already holds.

For each `log_id`, a witness accepts a checkpoint only if:

| check | refused as |
|---|---|
| the Ed25519 signature verifies against the witness's trusted public keys | invalid (`422`) |
| the checkpoint is for the expected log (if the witness is limited to one) | invalid (`422`) |
| `sequence` is not below the latest witnessed one | **rollback** (`409`) |
| the same `sequence` has the same `entry_hash` | **fork** (`409`) |
| `issued_at` is not before the latest witnessed one | conflict (`409`) |

Submitting the latest checkpoint again is a no-op (`200`), so publishing can be retried
safely. Stored checkpoints are never changed or removed.

A witness cannot check by itself that a new checkpoint *extends* an older one. That
needs the log. The check happens later: `check-witness` checks **every** witnessed
checkpoint against the log. Rewriting or truncating any history covered by a witnessed
checkpoint makes it fail, and the attacker cannot remove the evidence from the witness.

Two kinds of witness are built in:

- **File**: an append-only JSON Lines file, one signed checkpoint per line. Put it on
  storage the database's owners cannot write to, e.g. a mount owned by another team or
  object storage with write-once retention. On POSIX, writers take an exclusive lock.
- **HTTP**: a small witness server (`serve-witness`) that keeps such a file and accepts
  checkpoints with `POST`. Run it on a host the database's owners do not control.

## Command line

```bash
# publish to a file witness (the checkpoint is verified first)
python -m tamper_evident_audit.checkpoint publish checkpoints/latest.json \
    --witness /mnt/witness/audit-prod.jsonl --public-key checkpoint.pub.pem --log-id audit-prod
# OK: checkpoint of audit-prod at sequence 162 stored

# or to a witness server (bearer token from $AUDIT_WITNESS_TOKEN)
AUDIT_WITNESS_TOKEN=… python -m tamper_evident_audit.checkpoint publish checkpoints/latest.json \
    --witness https://witness.example.org/v1/checkpoints --public-key checkpoint.pub.pem

# any time: check every witnessed checkpoint against the log
python -m tamper_evident_audit.checkpoint check-witness https://witness.example.org/v1/checkpoints \
    --public-key checkpoint.pub.pem --log-id audit-prod --database-url postgresql://reader@host/db
# OK: all 37 witnessed checkpoints of audit-prod match the log
```

| command | options |
|---|---|
| `publish CHECKPOINT` | `--witness PATH-or-URL`, `--public-key PATH` (repeatable), `--log-id ID` |
| `check-witness WITNESS` | `--public-key PATH` (repeatable), `--log-id ID`, `--database-url URL` (default `$DATABASE_URL`) or `--file PATH` |
| `serve-witness` | `--store PATH`, `--public-key PATH` (repeatable), `--log-id ID`, `--host` (default `127.0.0.1`), `--port` (default `8090`) |

A witness target that starts with `http://` or `https://` is a server. Anything else is a
file path. Exit status: `0` success; `1` the checkpoint does not verify, the witness
refused it, or a witnessed checkpoint does not match the log (or none exist); `2` usage
errors, unreadable files, database errors and unreachable witnesses (retry later).

A typical schedule, after the chain verifier and `create`:

```bash
python -m tamper_evident_audit.checkpoint publish checkpoints/latest.json \
    --witness "$WITNESS_URL" --public-key checkpoint.pub.pem --log-id audit-prod
```

## Witness server

```bash
pip install 'tamper-evident-audit[checkpoint,service]'
AUDIT_WITNESS_TOKEN=… python -m tamper_evident_audit.checkpoint serve-witness \
    --store /var/lib/witness/checkpoints.jsonl --public-key checkpoint.pub.pem \
    --log-id audit-prod --host 0.0.0.0 --port 8090
```

| route | result |
|---|---|
| `POST /v1/checkpoints` | `201` stored, `200` already the latest, `409` rollback / fork / time going backwards, `422` malformed or bad signature, `400` not JSON, `413` body over 16 KiB, `401` missing or wrong bearer token |
| `GET /v1/checkpoints?log_id=ID` | `{"checkpoints": [...]}`, oldest first |
| `GET /v1/checkpoints/latest?log_id=ID` | the newest signed checkpoint, or `404` |

If `$AUDIT_WITNESS_TOKEN` is set, `POST` needs `Authorization: Bearer <token>`. Reading is
open: checkpoints hold only hashes and are meant to be public. Errors are RFC 9457 problem
details. Serve it behind TLS. The server only needs the **public** key; it can check
signatures but cannot make them.

## From Python

```python
from tamper_evident_audit.checkpoint.witness import FileWitness, HttpWitness, check_witnessed

FileWitness("/mnt/witness/audit-prod.jsonl", [public_key]).submit(signed)  # True if new
HttpWitness("https://witness.example.org/v1/checkpoints", token=token).submit(signed)

witnessed = HttpWitness("https://witness.example.org/v1/checkpoints").entries("audit-prod")
check_witnessed(witnessed, source, [public_key], log_id="audit-prod")  # raises CheckpointError
```

`submit` raises `WitnessConflict` (rollback, fork, time) or its base class
`WitnessRejected` (other refusals); `HttpWitness` raises `WitnessUnavailable` (an
`OSError`) when the server cannot be reached or answers unexpectedly.
`create_witness_app(witness, token=...)` in `checkpoint.witness_server` returns the
server as an ASGI app.

## Limits

- One witness is one more party to trust. For stronger guarantees, publish to several
  witnesses run by independent parties.
- A witness refuses a fork only if it sees both checkpoints. Have verifiers read from
  the witness rather than from checkpoints the log operator gives them.
- The file witness relies on the storage under it being append-only for the log's
  operators. The code never rewrites lines, but it cannot stop someone with write access
  to the file.
