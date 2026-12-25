# Archiving

`python -m tamper_evident_audit.archive` copies old entries out of the log into an
**archive directory** of self-verifying segment files. An archive can be checked on its
own, years later, without the database.

> **Status:** roadmap step 16 is in progress. Export and verification of archives work
> today, and the [chain verifier](verify.md#logs-with-an-archived-prefix) can verify a
> log whose prefix is in an archive. Partitioning `audit_events` and dropping archived
> partitions from the database come next; until then, archiving copies entries but
> does not remove them.

```bash
pip install 'tamper-evident-audit[postgres]'

# archive everything recorded before 2025, in segments of 100000 entries
python -m tamper_evident_audit.archive export --database-url postgresql://reader@host/db \
    --out /archive/audit-prod --recorded-before 2025-01-01T00:00:00Z

# or up to a given sequence number
python -m tamper_evident_audit.archive export --database-url ... --out /archive/audit-prod --upto 500000

# check the whole archive
python -m tamper_evident_audit.archive verify /archive/audit-prod
# OK: 5 segments, 500000 entries (sequences 1-500000); head 500000 7c2e…
```

| exit status | meaning |
|---|---|
| `0` | success |
| `1` | the log (export) or the archive (verify) does not verify |
| `2` | usage error, unreadable input, existing segment, or database error |

## Segments

Each segment covers a contiguous range of sequence numbers and is two files with a
zero-padded, sortable name:

- `segment-000000000001-000000100000.jsonl`: one entry per line, in sequence order,
  with its chain link and the exact stored canonical event text:

  ```json
  {"canonical_event": "{\"action\":…}", "entry_hash": "…", "event_digest": "…", "prev_hash": "…", "sequence": 1}
  ```

- `segment-000000000001-000000100000.manifest.json`:

  ```json
  {
    "format": "tamper-evident-audit/archive-segment/v1",
    "first_sequence": 1,
    "last_sequence": 100000,
    "count": 100000,
    "anchor": null,
    "head": {"sequence": 100000, "prev_hash": "…", "event_digest": "…", "entry_hash": "…"},
    "file": "segment-000000000001-000000100000.jsonl",
    "sha256": "…",
    "size": 73400320,
    "created_at": "2026-01-31T12:00:00Z"
  }
  ```

The **anchor** is the link just before the segment (`null` for a segment starting at
sequence 1) and the **head** is its last link. Each segment's anchor is the previous
segment's head, so the segments join into one chain.

## Export

`export` continues from the newest segment already in `--out` (or from sequence 1) up
to `--upto` or to the last entry recorded before `--recorded-before`, writing segments
of at most `--segment-size` entries. Before writing anything it:

- checks every entry like the [verifier](verify.md) does (valid, canonical event; query
  columns match; links recompute), so a tampered log is never archived;
- checks the entry just before the new range is exactly the archive's current head, so
  an archive can only grow by continuing the history it already holds. If the log was
  rewritten since the last export, export fails with exit status 1.

Each file is written to a temporary name, synced and renamed, the manifest last, so an
interrupted export never leaves a manifest pointing at a partial segment; just run it
again. Existing segments are never overwritten.

`--recorded-before` uses `recorded_at`, the database time when an entry was stored,
because it rises with `sequence` (`occurred_at` is the sender's clock and need not). It
picks the entry before the first one recorded at or after the given time, so it stays
correct even if the database clock ever stepped back. It scans the table, so on a large
log prefer `--upto` for frequent runs. `--file` reads a JSON Lines export of the read API
instead of the database (with `--upto` only).

## Verify

`verify DIR` checks, for every segment in order:

1. the manifest is well formed and its anchor and head links are self-consistent;
2. the segment starts where the previous one ended (the first at sequence 1), with its
   anchor equal to the previous head, so a missing or reordered segment is found;
3. the `.jsonl` file has the size and SHA-256 recorded in the manifest;
4. every event is valid and canonical, and every link recomputes from the anchor to the
   head.

Step 4 means an edit is found even if whoever made it also updated the manifest's
digest. What a self-contained archive cannot show on its own is that the *whole* chain
was replaced consistently. Compare the archive's head with a
[signed checkpoint](checkpoints.md) or an [external witness](witness.md) at or after
that sequence for that.

Keep archives on storage that the database's owners cannot write, ideally write-once
(object storage with retention lock, WORM media).

## From Python

```python
from pathlib import Path
from tamper_evident_audit.archive import archive_head, export_segment, verify_archive

directory = Path("/archive/audit-prod")
head = archive_head(directory)  # None for a new archive
manifest = export_segment(
    source, directory, head.sequence + 1 if head else 1, upto, expected_anchor=head
)
report = verify_archive(directory)  # report.ok, report.head, report.error
```

`source` is any [verifier entry source](verify.md#from-python), such as `PostgresSource`.
