# Hash chain

Every stored event gets a **chain link** that commits to the event and to the link before
it. Editing, deleting, inserting or reordering any past event changes every later link,
so the newest link's hash (the chain head) stands for the whole history.

```python
from tamper_evident_audit import HashChain, verify_chain

chain = HashChain()
link = chain.append(event)  # AuditEvent or a dict accepted by AuditEvent.from_dict
link.to_dict()
# {'sequence': 1, 'prev_hash': '000…0', 'event_digest': 'f281…', 'entry_hash': 'fd06…'}

verify_chain([(event, link)])  # returns the last link, or raises ChainError
```

## Definitions

All hashes are SHA-256, written as 64 lowercase hex characters. `JCS(x)` is the
[RFC 8785](canonical-json.md) canonical JSON of `x` as UTF-8 bytes. `||` is byte
concatenation.

**Event digest**

```
event_digest = SHA-256( "tamper-evident-audit:event:v1\n" || JCS(event.to_dict()) )
```

`event.to_dict()` is the normalised event (UTC timestamp with microseconds, lowercase
UUID, canonical IP address, `details` always present, `schema_version` included), so
inputs that mean the same thing produce the same digest.

**Entry hash**

```
entry_hash = SHA-256( "tamper-evident-audit:link:v1\n" ||
                      JCS({"event_digest": …, "prev_hash": …, "sequence": n}) )
```

- `sequence` starts at 1 and increases by exactly 1.
- `prev_hash` is the previous link's `entry_hash`; for sequence 1 it is the genesis
  value, 64 zeros.

The two ASCII prefixes (domain tags) make sure an event digest can never be presented as
an entry hash or the other way round. The `v1` in the tags lets the format evolve
without old and new hashes ever colliding.

## Verification

`verify_chain(entries, start=None)` takes `(event, link)` pairs in order and, for each:

1. checks `sequence` is the next expected number;
2. checks `prev_hash` equals the previous `entry_hash` (or genesis);
3. recomputes `event_digest` from the event;
4. recomputes `entry_hash` from the link.

It raises `ChainError` (with `.sequence` of the first bad link) at the first mismatch.
Pass `start=` a trusted earlier link to verify only the segment after it.

To verify the stored log (database or export) from the command line, in full or
incrementally, use the [chain verifier](verify.md).

What the chain alone does **not** stop: someone with write access rewriting the *entire*
tail and recomputing every link. [Signed checkpoints](checkpoints.md) and an external
witness (a later roadmap step) close that gap by fixing the head hash outside the
database.

## Test vectors

[`test-vectors/hash-chain-v1.json`](../test-vectors/hash-chain-v1.json) holds a short
chain for other implementations to check against. Each entry has:

- `input`: the event as sent (note the non-UTC time zone and upper-case IPv6 address in
  entry 2, which normalisation must handle);
- `canonical_event`: the exact canonical JSON that is hashed;
- `link`: the expected `sequence`, `prev_hash`, `event_digest` and `entry_hash`.

The file also states the hash function, both domain tags and the genesis hash. The test
suite recomputes every vector with plain `hashlib`, independently of the library code.
