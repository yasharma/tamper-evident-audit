# Client library: `emit()`

`tamper_evident_audit.client.AuditClient` sends events to the audit service's
[`POST /v1/events`](service.md). It uses only the Python standard library, so the
base package is enough on the sending side:

```bash
pip install tamper-evident-audit
```

```python
from tamper_evident_audit.client import AuditClient

audit = AuditClient("https://audit.example.internal", source="files-api")

receipt = audit.emit(
    "document.delete",
    actor={"type": "user", "id": "u-123"},
    resource={"type": "document", "id": "doc-42"},
    outcome="success",  # default
    details={"reason": "expired"},
)
receipt.event_id  # the event's UUID
receipt.link  # ChainLink(sequence, prev_hash, event_digest, entry_hash)
receipt.created  # False if the service already held this exact event
```

`actor`, `resource` and `context` take either schema objects (`Actor`, `Resource`,
`Context`) or plain mappings. `context` defaults to `{"source": <client source>}`; a
mapping without `source` gets the client's. `event_id` defaults to a new UUID4 and
`occurred_at` to now (UTC); pass them to record a known id or time.

## What `emit()` guarantees

- **Masked before anything else.** Secrets and personal data in `details` are
  masked before the event is built (see [masking](masking.md)); pass `masker=None` to
  the client to turn this off.
- **Validated before sending.** The event is built and checked locally, so a bad
  field raises `ValidationError` listing every problem and nothing is sent.
- **Safe retries.** Network errors (any `OSError`, including timeouts) and transient
  statuses (`408`, `425`, `429`, `500`, `502`, `503`, `504`) are retried up to
  `max_attempts` times (default 5). Every attempt sends the same bytes with the same
  `event_id`, so the service stores the event at most once even when a reply is lost.
- **Backoff.** Before attempt *n* + 1 the client waits a random time in
  `[0, min(max_backoff, backoff · 2ⁿ⁻¹))` seconds ("full jitter", defaults 0.2 s and
  10 s), or the server's numeric `Retry-After`, capped at `max_backoff`.
- **Checked receipts.** On `200`/`201` the client recomputes the event digest and the
  link's entry hash. If the service's link does not match what was sent,
  `InvalidReceipt` is raised.
- **No redirects.** A `3xx` is not followed (it would turn the `POST` into a `GET`)
  and fails with `DeliveryFailed`.

`emit()` blocks until one of those outcomes. It is not durable on its own: if the
process dies or the service stays down past the last retry, the event exists only in
the exception. The [transactional outbox and relay](outbox.md) build on this client to
close that gap.

## Errors

All inherit from `EmitError`.

| exception | when | retry later? |
|---|---|---|
| `EventRejected` | the service answered `4xx` (other than `408`/`425`/`429`). `status`, `title`, `detail` and the field `errors` come from the RFC 9457 body. `409` means the `event_id` already holds a different event. | no — fix the event |
| `DeliveryFailed` | every attempt failed, or an unexpected status (e.g. `3xx`). `attempts` and `reason` say why. The event may or may not be stored. | yes — resending the same event is safe |
| `InvalidReceipt` | the service claimed success with a link that does not match the event | investigate |
| `Unauthorized` | a subclass of `EventRejected`: `401` / `403`, or no access token could be obtained. The event may be fine. | yes — after fixing credentials |

Invalid input raises `ValidationError` (or `ValueError` when no `source` is known)
before any request.

## Options

```python
AuditClient(
    base_url,  # http:// or https:// service root
    source=None,  # default context.source
    token=None,  # access token provider, e.g. ClientCredentials(...); see auth.md
    headers=None,  # extra headers on every request
    timeout=5.0,  # seconds per attempt
    max_attempts=5,
    backoff=0.2,
    max_backoff=10.0,
    transport=urllib_transport,  # swap in your own HTTP stack
    masker=DEFAULT_MASKER,  # a Masker for details, or None for no masking
)
```

`build_event(...)` takes the same arguments as `emit()` and returns the validated
`AuditEvent` without sending it; `send(event)` delivers a ready-made event. Together
they let a caller fix an event's id before the first attempt, e.g. to store it
alongside business data.

A transport is any callable `(url, body, headers, timeout) -> HttpResponse` that raises
`OSError` for network failures. The default uses `urllib.request`, honours the usual
proxy environment variables, and uses Python's default TLS context (certificates and host names are verified).

A client keeps no connections or mutable state and can be shared between threads.

## Authentication

The service requires an OIDC / JWT access token with the `audit.write` scope. Pass a
token provider and the client adds `Authorization: Bearer ...` to every attempt:

```python
from tamper_evident_audit.oauth import ClientCredentials

token = ClientCredentials(
    token_url, client_id="files-api", client_secret=secret, scope="audit.write"
)
audit = AuditClient("https://audit.example.internal", source="files-api", token=token)
```

On a `401` the client asks the provider for a fresh token and retries once. See
[auth.md](auth.md#senders-the-client-credentials-grant).
