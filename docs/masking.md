# Masking secrets and personal data

The audit log is append-only and hash-chained: once a value is stored it can never be
edited or deleted without breaking verification. A password or a customer's email
address that reaches the log stays there forever. So `details` are masked **on the
sender**, before the event is validated, hashed, written to the outbox or sent.

Masking is **on by default** in `AuditClient`, `build_event()` and `Outbox`:

```python
audit.emit(
    "user.password_reset",
    actor={"type": "user", "id": "u-123"},
    resource={"type": "user", "id": "u-123"},
    details={"new_password": "hunter2", "note": "requested by bob@example.com"},
)
# stored details: {"new_password": "[REDACTED]", "note": "requested by [REDACTED:email]"}
```

Only `details` is masked. The structured fields (`actor.id`, `resource.id`,
`context.client_ip`, ...) are meant to hold identifiers, and are never secrets.

## Rules

Rules apply recursively through objects and arrays.

### Secret keys

A value whose key names a secret is replaced by `"[REDACTED]"`, whatever its type
(objects and arrays included). Only `null` is kept, since it shows that no value was
given. The default terms are:

`password`, `passwd`, `passphrase`, `pwd`, `secret`, `token`, `apikey`, `accesskey`,
`privatekey`, `signingkey`, `encryptionkey`, `authorization`, `credential`, `cookie`,
`sessionid`, `otp`, `pin`, `cvv`, `cvc`.

### Personal-data keys

Each string or number under a key that names personal data is replaced by
`"[REDACTED]"`, or by a pseudonym (see below). Objects and arrays keep their shape, and
`null` and booleans (`email_verified: true`) are kept. The default terms are:

`email`, `phone`, `mobile`, `msisdn`, `ssn`, `socialsecurity`, `nationalid`, `taxid`,
`passport`, `driverlicense`, `driverslicense`, `dateofbirth`, `birthdate`, `dob`,
`iban`, `cardnumber`, `creditcard`, `streetaddress`, `postaladdress`, `homeaddress`.

### How keys are matched

A key is split into words at separators and camelCase boundaries, then lowercased:
`X-Api-Key` → `x api key`, `userPassword` → `user password`.

- Terms of **five or more** characters match anywhere in the joined words, so
  `db_password`, `userPassword`, `client_secret` and `X-Api-Key` (`xapikey`) all match.
- **Shorter** terms (`pin`, `dob`, `otp`, `ssn`, `pwd`, ...) must equal a whole word, so
  `card_pin` matches but `shipping` and `adobe_id` do not.

Matching errs toward masking: `token_count` is masked because it contains `token`. Use
`allow_keys` for keys like that.

### Value patterns

Every other string is scanned for these shapes. Each match is replaced by
`[REDACTED:<rule>]`:

| rule | matches |
|---|---|
| `private-key` | PEM `-----BEGIN ... PRIVATE KEY-----` blocks (to the end of the string if unterminated) |
| `jwt` | JSON Web Tokens (`eyJ...`.`...`.`...`) |
| `credential` | `Bearer <token>` and `Basic <base64>`, where the token has at least 8 characters and at least one digit or symbol |
| `url-password` | the `user:password` part of a URL such as `postgresql://app:pw@host/db` |
| `email` | email addresses |
| `card` | 13 to 19 digit numbers, optionally grouped by spaces or dashes, that pass the Luhn check |

Value patterns also apply under allowed keys. Dictionary keys themselves are not
rewritten, so do not use personal data as keys.

## Configuration

```python
from tamper_evident_audit import Masker
from tamper_evident_audit.client import AuditClient

masker = Masker(
    extra_secret_keys=["recovery_code"],  # added to the defaults
    extra_personal_keys=["employee_no"],
    allow_keys=["token_count"],  # never masked by key
)
audit = AuditClient("https://audit.example.internal", source="files-api", masker=masker)
```

| argument | meaning |
|---|---|
| `secret_keys`, `personal_keys` | replace the default term lists |
| `extra_secret_keys`, `extra_personal_keys` | add terms to the lists |
| `allow_keys` | keys never masked by key (compared ignoring case and punctuation) |
| `value_rules` | replace the default `ValueRule`s; `ValueRule(name, pattern, accept=None)` |
| `pseudonym_key` | bytes (at least 16); turns personal values into pseudonyms |

Pass `masker=None` to `AuditClient`, `Outbox` or `build_event()` to send `details`
unmasked. `AuditClient.send(event)` sends a ready-made event exactly as given. Masking
happens when an event is built, not when it is sent.

`Masker().mask(details)` returns a masked copy and does not change its input. It is
deterministic, so a retried or re-enqueued event gets the same bytes and the same
digest. A masker has no mutable state and can be shared between threads.

## Pseudonyms

Redaction hides a value completely. Sometimes you need to know that two events concern
the *same* person without knowing who it is. With a `pseudonym_key`, personal values
become:

```
pseudonym:<first 32 hex digits of HMAC-SHA256(pseudonym_key, value)>
```

Strings are hashed as UTF-8, and numbers as their RFC 8785 canonical JSON. The same
value with the same key always gives the same pseudonym. Without the key, nobody can
reverse it or test guesses against it. So:

- keep the key secret, and out of the audit database;
- share it only between senders whose events must be correlated;
- treat it as personal data: whoever holds it can confirm a guessed value. Destroying
  the key makes the existing pseudonyms permanently unlinkable.

Secrets are always redacted, never pseudonymised.

## Limits

Masking is a safety net, not a guarantee. It cannot recognise every secret, for
example a password in free text with no telling key or shape. The best defence is
still to keep sensitive values out of `details` in the first place.
