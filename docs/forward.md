# SIEM forwarder (syslog / HTTP)

The forwarder copies new log entries to a SIEM or log collector, either as syslog
messages (UDP, TCP or TLS) or as JSON over HTTP(S). It runs as its own process with
read-only access to the log, like the chain verifier.

```bash
python -m tamper_evident_audit.forward \
    --database-url postgresql://reader@host/db \
    --to tls://siem.example.org:6514 --allow siem.example.org:6514 \
    --ca-file /etc/ssl/siem-ca.pem \
    --state /var/lib/audit-forward/state.json --follow
```

## How it works

1. The forwarder loads its **cursor** from the state file: the chain link of the last
   entry it delivered (none on first use, so it starts at sequence 1).
2. It checks that the cursor entry is still in the log unchanged, so already-forwarded
   history that was rewritten or truncated is reported rather than silently skipped.
3. It reads the entries after the cursor up to the current head and checks each exactly
   as the [chain verifier](verify.md) does: valid event, canonical form, query columns,
   event digest, sequence and back-link.
4. It sends them in batches (`--batch-size`, default 100) and saves the new cursor after
   every delivered batch (atomically: temporary file, then rename).

An entry that fails a check is **never forwarded**. The entries before it are delivered,
the problem is printed and the exit status is 1 — even with `--follow`, so a tampered
log stops the forwarder and gets attention.

Delivery is **at least once**: if a batch fails or the process stops mid-batch, the batch
is sent again on the next pass. Each record carries its `sequence` and `entry_hash`, so
a SIEM can drop duplicates.

With `--follow` the forwarder keeps running and looks for new entries every
`--interval` seconds (default 5). Delivery errors are printed and retried on the next
pass; it prints a line only when it forwards something or finds a problem.

## Egress allowlist

The forwarder can read the whole log, so it only connects to destinations on an
explicit allowlist. Nothing is allowed by default: an empty allowlist is an error. The
destination is checked when the forwarder starts and again before every connection.

Entries are `HOST:PORT`, passed with `--allow` (repeatable) or comma-separated in
`$AUDIT_FORWARD_ALLOW`:

| Entry                    | Allows                                                   |
|--------------------------|----------------------------------------------------------|
| `siem.example.org:6514`  | exactly that name (case-insensitive) on port 6514        |
| `*.example.org:443`      | any name below `example.org` (not `example.org` itself)  |
| `192.0.2.10:514`         | that IP address, when the destination is an IP literal   |
| `10.0.0.0/8:514`         | any address in that network                              |
| `[2001:db8::/32]:443`    | IPv6 addresses and networks go in brackets               |
| `siem.example.org:*`     | any port                                                 |

Names match names and networks match IP literals: `127.0.0.1:80` does not allow
`localhost`. The forwarder connects to the name you allowed, so whoever controls that
name's DNS decides where it resolves; allow IP addresses if that matters to you.

In addition, the HTTP sink never follows redirects (a `3xx` answer is a delivery
error) and ignores `HTTP(S)_PROXY` environment variables, so traffic goes only to the
allowlisted host. URLs with embedded credentials are refused; use
`$AUDIT_FORWARD_TOKEN` instead.

The allowlist is a guard in the forwarder itself. Enforce egress in the network too
(firewall or network policy) where you can.

## Records

Every entry is sent as a *record* with the same shape as a [read API](read-api.md)
result, so a SIEM that keeps records can re-check them with the verifier:

```json
{"sequence": 7, "prev_hash": "…", "event_digest": "…", "entry_hash": "…",
 "event": {"event_id": "…", "occurred_at": "2024-01-31T12:00:07.000000Z", "action": "document.delete", …}}
```

Records are serialised as canonical JSON ([RFC 8785](canonical-json.md)). Events are
forwarded exactly as stored; details were already [masked](masking.md) by the sender.

## Syslog

`--to udp://HOST[:PORT]` (RFC 5426, default port 514), `tcp://HOST[:PORT]` (RFC 6587
octet counting, default 514) or `tls://HOST[:PORT]` (RFC 5425, default 6514). TLS uses
the system trust store, or `--ca-file`, and checks the server's host name.

Each record becomes one RFC 5424 message:

```
<109>1 2024-01-31T12:00:07.000000Z fwd-1 tamper-evident-audit - document.delete [audit@32473 sequence="7" entryHash="…" eventId="…" outcome="success"] BOM{record}
```

* **PRI**: facility `--facility` (default 13, "log audit") and severity 5 (notice) for
  `success`/`unknown` outcomes, 4 (warning) for `failure`/`denied`.
* **TIMESTAMP** is the event's `occurred_at`; **HOSTNAME** is `--hostname` (default:
  this machine's name); **APP-NAME** is `--app-name`.
* **MSGID** is the event's action, or `-` if it is longer than 32 characters.
* **STRUCTURED-DATA** uses the SD-ID `audit@32473`. 32473 is the enterprise number RFC
  5612 reserves for documentation; the library's `SyslogSink(sd_id=...)` takes one
  under your own enterprise number.
* **MSG** is a UTF-8 byte order mark followed by the record.

Plain syslog has no acknowledgements: a message the receiver loses after it was
written to the socket is not resent, and UDP can drop or truncate messages silently.
Prefer TLS, and HTTP where your SIEM offers an HTTP collector.

## HTTP

`--to https://collector.example.org/path` sends each batch as one `POST`:

* `--http-format ndjson` (default): one record per line, `application/x-ndjson`;
* `--http-format json`: a JSON array, `application/json`.

The bearer token in `$AUDIT_FORWARD_TOKEN`, if set, is sent as
`Authorization: Bearer …`. Only a `2xx` answer counts as delivered; anything else is
retried. `--ca-file` sets the CA bundle for HTTPS. The library's `HttpSink(headers=...)`
adds collector-specific headers.

## State file

```json
{"format": "tamper-evident-audit/forward-state/v1",
 "head": {"sequence": 120, "prev_hash": "…", "event_digest": "…", "entry_hash": "…"},
 "forwarded_at": "2026-01-31T12:00:00Z"}
```

Deleting it makes the forwarder start again from sequence 1. Keep it where the
database's owners cannot write it, as for the verifier's state file.

## Exit status

| Status | Meaning                                                                     |
|--------|-----------------------------------------------------------------------------|
| 0      | every entry up to the head was forwarded (or `--follow` was interrupted)    |
| 1      | a chain problem stopped forwarding; the entries before it were delivered    |
| 2      | usage, allowlist, state file, input, database or delivery error             |

## Library

```python
from tamper_evident_audit.forward import EgressAllowlist, SyslogSink, forward
from tamper_evident_audit.verify.sources import open_source

allowlist = EgressAllowlist.parse(["siem.example.org:6514"])
sink = SyslogSink("tls://siem.example.org", allowlist=allowlist, hostname="fwd-1")
with open_source("postgresql://reader@host/db", None) as source:
    report = forward(source, sink, cursor=None, on_progress=print)
```
