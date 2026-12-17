# Authentication: OIDC / JWT bearer tokens

The audit service does not manage users or passwords. It trusts one OAuth 2.0 /
OpenID Connect identity provider (any standards-compliant one) and accepts its signed
JWT access tokens as bearer tokens ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)):

```
Authorization: Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6...
```

## Scopes

| scope | allows |
|---|---|
| `audit.write` | sending events: `POST /v1/events` |
| `audit.read` | reading the log: `GET /v1/events`, `GET /v1/events/{event_id}` ([read-api.md](read-api.md)) |

Scopes are read from the token's `scope` claim (space-separated string, as in
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) or, if that is absent, from `scp`
(a list or a string). Give sending services only `audit.write` and people or tools that
investigate only `audit.read`; no one needs both.

## What the service checks

A token is accepted only if all of these hold:

- **Signature.** It verifies with a key from the issuer's JSON Web Key Set
  ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)).
- **Algorithm.** The header's `alg` is an asymmetric algorithm: `RS256/384/512`,
  `PS256/384/512`, `ES256/384/512` or `EdDSA`. `none` and the shared-secret `HS*`
  algorithms are always refused, which rules out the "alg confusion" attacks. The
  algorithm must also fit the key: its type (`kty`), its curve for `ES*`, and the key's
  own `alg` if the key set declares one. RSA keys must be at least 2048 bits. Keys
  marked `"use": "enc"` are never used.
- **Key id.** The header's `kid` names a key in the set. A token without `kid` is
  accepted only when the set holds exactly one signing key.
- **Claims.** `iss` equals the configured issuer exactly, `aud` is (or contains) the
  configured audience, `exp` is in the future, `nbf` and `iat` are not, and `sub` is a
  non-empty string. Clocks may differ by up to 30 seconds.
- **Size.** Tokens over 16 KiB are refused before parsing.

The check runs before the request body is read, so unauthenticated callers cannot make
the service parse or store anything.

## Finding the keys

By default the service uses [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html):
it fetches `<issuer>/.well-known/openid-configuration`, checks that the document's
`issuer` matches exactly, and loads the key set from its `jwks_uri`. You can instead
give the key set URL directly with `--jwks-url`.

- Keys are fetched over HTTPS only and cached for 5 minutes.
- A token signed with an unknown `kid` triggers an early refresh, so key rotation at
  the provider takes effect at once — but at most one refresh per 30 seconds, so tokens
  with made-up key ids cannot be used to flood the provider.
- If a refresh fails, the cached keys stay in use. If no keys could ever be loaded,
  requests get `503` (retryable) rather than `401`.

## Running the service with authentication

```bash
python -m tamper_evident_audit.service --database-url postgresql://writer@db/audit \
    --oidc-issuer https://idp.example.internal/realms/main \
    --oidc-audience audit-service
```

| option | environment | meaning |
|---|---|---|
| `--oidc-issuer` | `AUDIT_OIDC_ISSUER` | the issuer, exactly as it appears in `iss` |
| `--oidc-audience` | `AUDIT_OIDC_AUDIENCE` | the audience the service requires in `aud` |
| `--jwks-url` | `AUDIT_JWKS_URL` | key set URL; skips discovery |
| `--insecure-no-auth` | | accept requests without tokens (local testing only) |

The service refuses to start without an issuer and audience unless
`--insecure-no-auth` is given, and logs a warning when it is.

Configure your identity provider so that tokens for the audit service carry its
audience in `aud` (many providers do this through a "resource", "API" or "audience"
setting) and the scopes above.

## Errors

| status | `WWW-Authenticate` | when |
|---|---|---|
| `401` | `Bearer realm="audit"` | no `Authorization` header |
| `400` | `Bearer ..., error="invalid_request"` | the header is not `Bearer <token>` |
| `401` | `Bearer ..., error="invalid_token"` | bad signature, wrong issuer or audience, expired, unknown key, ... |
| `403` | `Bearer ..., error="insufficient_scope", scope="audit.write"` | the token lacks the scope |
| `503` | | the signing keys cannot be loaded; retry later |

Bodies are RFC 9457 problem details. Descriptions are deliberately generic (for example
"the access token is not valid") and never echo the token.

## Senders: the client credentials grant

Sending services authenticate as themselves with the OAuth 2.0 client credentials grant
([RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4)).
`tamper_evident_audit.oauth.ClientCredentials` does this with the standard library only:

```python
import os

from tamper_evident_audit.client import AuditClient
from tamper_evident_audit.oauth import ClientCredentials

token = ClientCredentials(
    "https://idp.example.internal/oauth2/token",
    client_id="files-api",
    client_secret=os.environ["AUDIT_CLIENT_SECRET"],
    scope="audit.write",
    audience="audit-service",  # optional; for providers that need it to set `aud`
)
audit = AuditClient("https://audit.example.internal", source="files-api", token=token)
```

- The client id and secret are sent with HTTP Basic (`client_secret_basic`). The token
  URL must be HTTPS (plain HTTP is allowed only for `localhost`).
- Tokens are cached and renewed 30 seconds before `expires_in` runs out.
- If the audit service answers `401`, the client drops the cached token and retries
  once at once with a fresh one; a second `401`, or a `403`, raises `Unauthorized`.
- Network errors and `5xx` / `429` from the token endpoint are retried like any other
  transient failure; a refused token request (wrong secret, unknown scope) raises
  `Unauthorized` straight away.

`token=` accepts any callable returning a token string, so tokens from other sources
(a workload identity file, a sidecar, a secrets manager) work too; give it an
`invalidate()` method to get the refresh-on-`401` behaviour.

The outbox relay takes the same settings; see [outbox.md](outbox.md#authentication).
