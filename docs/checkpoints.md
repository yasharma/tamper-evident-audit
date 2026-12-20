# Signed checkpoints

The [hash chain](hash-chain.md) shows that history is internally consistent, but someone
with write access to the database could rewrite the tail and recompute every later link.
A **checkpoint** closes that gap: it is a signed statement of the chain head, kept
outside the database. Each entry hash commits to every entry before it, so a checkpoint
of sequence *n* fixes the entire history up to *n*. Forging a new one needs the signing
key, which the database's owners should not have.

```bash
pip install 'tamper-evident-audit[checkpoint,postgres]'
```

## Command line

```bash
# once: create a key pair (the private key file is mode 0600 and never overwritten)
python -m tamper_evident_audit.checkpoint keygen \
    --private-key /secure/checkpoint.pem --public-key checkpoint.pub.pem
# key_id 21fe31df…

# on a schedule: sign the current head
python -m tamper_evident_audit.checkpoint create --key /secure/checkpoint.pem \
    --log-id audit-prod --database-url postgresql://reader@host/db \
    --output checkpoints/latest.json

# any time, anywhere: check the signature, and that the log still matches
python -m tamper_evident_audit.checkpoint verify checkpoints/latest.json \
    --public-key checkpoint.pub.pem --log-id audit-prod \
    --database-url postgresql://reader@host/db
# OK: checkpoint of audit-prod at sequence 162 (issued 2026-01-31T12:00:00Z), signature valid; the log matches it
```

| command | options |
|---|---|
| `keygen` | `--private-key PATH`, `--public-key PATH` |
| `create` | `--key PATH`, `--log-id ID`, `--sequence N` (default: the head), `--output PATH` (default: stdout), `--database-url URL` (default `$DATABASE_URL`) or `--file PATH` |
| `verify CHECKPOINT` | `--public-key PATH` (repeatable), `--log-id ID`, and optionally `--database-url URL` or `--file PATH` to check against the log |

If `$AUDIT_CHECKPOINT_PASSPHRASE` is set, `keygen` encrypts the private key with it and
`create` uses it to decrypt.

Exit status: `0` success; `1` the checkpoint cannot be issued (empty log, head entry
does not match its event) or does not verify (bad signature, unknown key, wrong log,
log disagrees); `2` usage errors, unreadable files and database errors.

`create` checks that the link it signs matches its own event, but does not verify the
chain before it. Run the [chain verifier](verify.md) first, and sign the head it
verified so entries appended in between are not signed unchecked:

```bash
python -m tamper_evident_audit.verify --database-url "$DB" --state /secure/verify-state.json &&
python -m tamper_evident_audit.checkpoint create --key /secure/checkpoint.pem \
    --log-id audit-prod --database-url "$DB" \
    --sequence "$(jq .head.sequence /secure/verify-state.json)" --output checkpoints/latest.json
```

`verify` with a log checks that the entry at the checkpoint's sequence still exists,
still has the signed entry hash, and still matches its event. Together with a chain
verifier run (which checks every link up to the head), that proves the history covered
by the checkpoint is unchanged. Truncating the log below the checkpoint, or rewriting
any entry at or before it, is reported.

## Format

A signed checkpoint is a JSON document:

```json
{
  "checkpoint": {
    "entry_hash": "9cfcd50e5ac97f6e4d820587bb6d05edcf97ae7d4f1641055103f1a8baf35346",
    "format": "tamper-evident-audit/checkpoint/v1",
    "issued_at": "2024-02-01T00:00:00Z",
    "log_id": "example-audit-log",
    "sequence": 3
  },
  "key_id": "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9",
  "signature": "CK/j/tcqSRl/3CKzKqdyxkt/u4zExGpYvqKeoyzbeDIPn5kDHN1QDybXFyKHPoY8YCibi8VtJWB+vWgU0tmhDw=="
}
```

- `log_id`: a name for the log, 1–200 printable ASCII characters without spaces, so a
  checkpoint of one log (say, a test environment) cannot be passed off as another's.
- `sequence`, `entry_hash`: the checkpointed link ([hash-chain.md](hash-chain.md)).
- `issued_at`: UTC, whole seconds.
- `key_id`: hex SHA-256 of the 32-byte raw public key. It only selects which trusted key
  to try; it is not covered by the signature and is not trusted on its own.
- `signature`: Ed25519 (RFC 8032), standard padded base64 (RFC 4648), over

```
CHECKPOINT_TAG || JCS(checkpoint)
CHECKPOINT_TAG = "tamper-evident-audit:checkpoint:v1\n"
```

where `JCS` is [RFC 8785 canonical JSON](canonical-json.md). The domain tag stops a
checkpoint signature from being valid for any other message the same key might sign.
Unknown fields are rejected, so the format can only change with a new `format` value.

## Keys

Keys are PEM files: PKCS#8 for the private key, SubjectPublicKeyInfo for the public
key, as produced by `keygen` (or `openssl genpkey -algorithm ed25519`). Keep the private
key on the host that runs `create` and nowhere the database's owners can read it. Give
the public key to anyone who should be able to verify.

To rotate, generate a new key, start signing with it, and have verifiers trust both
public keys (`--public-key old.pem --public-key new.pem`) until old checkpoints no longer
matter.

## From Python

```python
from tamper_evident_audit.checkpoint import (
    Checkpoint,
    SignedCheckpoint,
    check_against_log,
    head_link,
    sign_checkpoint,
    verify_checkpoint,
)
from tamper_evident_audit.checkpoint.keys import load_private_key, load_public_key

signed = sign_checkpoint(Checkpoint.for_link(head_link(source), "audit-prod"), private_key)
text = signed.to_json()

checkpoint = verify_checkpoint(SignedCheckpoint.from_json(text), [public_key])
check_against_log(checkpoint, source)  # raises CheckpointError if the log disagrees
```

`source` is any verifier [entry source](verify.md#from-python).

## Test vector

[`test-vectors/checkpoint-v1.json`](../test-vectors/checkpoint-v1.json) signs the head of
the [hash chain vectors](hash-chain.md#test-vectors) with the RFC 8032 section 7.1
test 1 key. It gives the exact signed message, key id and signature; Ed25519 is
deterministic, so another implementation must produce the same bytes. Never use that
key for real checkpoints.

## Limits

A checkpoint is only as useful as where it is kept. If the same people who can rewrite
the database can also replace the checkpoint files, they can delete inconvenient ones.
Publishing checkpoints to an external witness (next roadmap step) addresses that.
