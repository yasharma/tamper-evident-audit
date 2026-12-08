# Event schema (version 1)

Every audit event answers: **who** (`actor`) did **what** (`action`) to **which thing**
(`resource`), **when** (`occurred_at`), with what **result** (`outcome`), and **where**
(`context`). Anything else goes in `details`.

```json
{
  "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
  "occurred_at": "2024-01-31T12:00:00.000000Z",
  "actor": {"type": "user", "id": "u-123", "name": "Example User"},
  "action": "document.delete",
  "resource": {"type": "document", "id": "doc-42"},
  "outcome": "success",
  "context": {"source": "files-api", "request_id": "req-1", "client_ip": "192.0.2.10"},
  "details": {"reason": "cleanup"},
  "schema_version": 1
}
```

## Fields

| Field | Required | Rules |
| --- | --- | --- |
| `event_id` | yes | UUID chosen by the sender. Used to drop duplicates on retry. |
| `occurred_at` | yes | RFC 3339 timestamp **with** a zone (`Z` or `±hh:mm`), at most microsecond precision. |
| `actor.type` | yes | `user`, `service`, `system` or `anonymous`. |
| `actor.id` | yes | Stable identifier, 1–256 chars, no control characters. Never a secret. |
| `actor.name` | no | Display label, up to 256 chars. |
| `action` | yes | Lowercase dotted name, e.g. `user.login`, `invoice.approve`; up to 128 chars. |
| `resource.type` | yes | Lowercase token (`a-z 0-9 _ . -`, starts with a letter), up to 64 chars. |
| `resource.id` | yes | Identifier, 1–256 chars. |
| `resource.name` | no | Display label, up to 256 chars. |
| `outcome` | yes | `success`, `failure`, `denied` or `unknown`. |
| `context.source` | yes | Name of the emitting service (lowercase token). |
| `context.request_id`, `context.trace_id`, `context.tenant_id` | no | Identifiers. |
| `context.client_ip` | no | IPv4 or IPv6 address. |
| `context.user_agent` | no | Up to 512 chars. |
| `details` | no | JSON object, see below. Defaults to `{}`. |
| `schema_version` | no | Must be `1` if given. |

Unknown fields are rejected at every level, so typos are caught early. A JSON `null` for
an optional field is treated the same as leaving it out.

## `details`

`details` must be JSON that hashes the same way everywhere (see RFC 8785, used later for
the hash chain), so:

- integers must be within ±(2⁵³ − 1); floats must be finite;
- object keys must be strings; strings must be valid Unicode (no lone surrogates);
- nesting is limited to 8 levels and the compact JSON form to 16 KiB.

## Normalised form

`AuditEvent.to_dict()` always produces the same shape for the same event: lowercase
UUID, UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SS.ffffffZ`, compressed IP address,
optional fields omitted when absent, and `schema_version` always present. This is the
form that gets canonicalised and hashed.

## Python usage

```python
from tamper_evident_audit import AuditEvent, ValidationError

try:
    event = AuditEvent.from_dict(payload)
except ValidationError as exc:
    for error in exc.errors:  # every problem, not just the first
        print(error.path, error.message)
```

Events can also be built directly (`AuditEvent(...)`, `Actor(...)`, …); the same
validation runs and a `ValidationError` is raised on bad input.
