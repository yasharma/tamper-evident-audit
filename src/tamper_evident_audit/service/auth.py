"""Bearer-token authentication for the audit service: OAuth 2.0 / OIDC access tokens as JWTs.

Callers send ``Authorization: Bearer <token>`` (RFC 6750). A :class:`JWTAuthenticator`
accepts the token only if:

* its signature verifies with a key from the issuer's JSON Web Key Set (RFC 7517), found
  through OpenID Connect Discovery or configured directly;
* it uses an allowed asymmetric algorithm (``RS*``, ``PS*``, ``ES*``, ``EdDSA``) that
  fits the key — ``none`` and shared-secret ``HS*`` algorithms are never accepted;
* ``iss`` equals the configured issuer, ``aud`` contains the configured audience, and
  ``exp`` / ``nbf`` / ``iat`` hold (with a small clock-skew leeway);
* it has a ``sub``.

Permissions come from scopes, read from the ``scope`` claim (a space-separated string,
RFC 8693 / RFC 9068) or ``scp`` (a list or string). Sending events needs
:data:`SCOPE_WRITE`; reading the log needs :data:`SCOPE_READ`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.parse
import urllib.request
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

__all__ = [
    "DEFAULT_ALGORITHMS",
    "SCOPE_READ",
    "SCOPE_WRITE",
    "AuthError",
    "Authenticator",
    "Fetcher",
    "JWTAuthenticator",
    "KeySource",
    "Principal",
    "RemoteJWKS",
    "StaticJWKS",
    "bearer_token",
    "https_fetch",
]

log = logging.getLogger(__name__)

#: Scope needed to send events (``POST /v1/events``).
SCOPE_WRITE = "audit.write"
#: Scope needed to read events from the log.
SCOPE_READ = "audit.read"

#: Asymmetric JWS algorithms accepted by default.
DEFAULT_ALGORITHMS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)

_ASYMMETRIC = frozenset(DEFAULT_ALGORITHMS)
_EC_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}
_MIN_RSA_BITS = 2048

#: Longest token accepted; anything bigger is refused before parsing.
MAX_TOKEN_LENGTH = 16 * 1024
#: Largest discovery document or key set the default fetcher reads.
MAX_DOCUMENT_BYTES = 512 * 1024


# --------------------------------------------------------------------------- results


@dataclass(frozen=True, slots=True)
class Principal:
    """An authenticated caller: the token's subject, issuer, scopes and all claims."""

    subject: str
    issuer: str
    scopes: frozenset[str]
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)


class AuthError(Exception):
    """A request is not authenticated (``401``) or not allowed (``403``).

    ``error`` is the RFC 6750 error code (``invalid_request``, ``invalid_token``,
    ``insufficient_scope``) or ``None`` when no credentials were sent at all.
    ``description`` is safe to show to the caller; it never echoes the token.
    """

    def __init__(
        self, status: int, error: str | None, description: str, *, scope: str | None = None
    ) -> None:
        super().__init__(description)
        self.status = status
        self.error = error
        self.description = description
        self.scope = scope

    def challenge(self, realm: str = "audit") -> str:
        """The ``WWW-Authenticate`` header value for this error (RFC 6750 §3)."""
        params = [f'realm="{realm}"']
        if self.error:
            params.append(f'error="{self.error}"')
            params.append(f'error_description="{_quote_safe(self.description)}"')
        if self.scope:
            params.append(f'scope="{self.scope}"')
        return "Bearer " + ", ".join(params)

    @classmethod
    def missing(cls) -> AuthError:
        return cls(401, None, "send an access token as 'Authorization: Bearer <token>'")

    @classmethod
    def invalid_token(cls, description: str = "the access token is not valid") -> AuthError:
        return cls(401, "invalid_token", description)

    @classmethod
    def insufficient_scope(cls, scope: str) -> AuthError:
        return cls(403, "insufficient_scope", f"the token lacks the {scope!r} scope", scope=scope)


def _quote_safe(text: str) -> str:
    """RFC 6750 restricts error_description to printable ASCII without ``"`` and ``\\``."""
    return "".join(c for c in text if 0x20 <= ord(c) <= 0x7E and c not in '"\\')


def bearer_token(authorization: str | None) -> str:
    """Extract the token from an ``Authorization`` header (RFC 6750 §2.1)."""
    if authorization is None or not authorization.strip():
        raise AuthError.missing()
    scheme, _, token = authorization.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or " " in token:
        raise AuthError(400, "invalid_request", "use 'Authorization: Bearer <token>'")
    return token


# ------------------------------------------------------------------------------- keys


class KeySource(Protocol):
    """Finds the verification key for a token's ``kid`` and ``alg``."""

    async def get_key(self, kid: str | None, alg: str) -> jwt.PyJWK: ...


def _select(keys: list[dict[str, Any]], kid: str | None, alg: str) -> jwt.PyJWK | None:
    """Pick the signing key for ``kid`` (or the only key, if the token has no ``kid``)."""
    candidates = [
        k
        for k in keys
        if k.get("use", "sig") == "sig"
        and ("alg" not in k or k["alg"] == alg)
        and (kid is None or k.get("kid") == kid)
    ]
    if len(candidates) != 1:
        return None
    data = candidates[0]
    if alg in _EC_CURVES and data.get("crv") != _EC_CURVES[alg]:
        raise AuthError.invalid_token("the signing key does not fit the token's algorithm")
    try:
        key = jwt.PyJWK(data, alg)
    except jwt.PyJWTError:
        raise AuthError.invalid_token(
            "the signing key does not fit the token's algorithm"
        ) from None
    if isinstance(key.key, RSAPublicKey) and key.key.key_size < _MIN_RSA_BITS:
        raise AuthError.invalid_token("the signing key is too weak")
    return key


def _key_list(jwks: Mapping[str, Any]) -> list[dict[str, Any]]:
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise ValueError("a JWK Set needs a 'keys' list")
    return [k for k in keys if isinstance(k, dict)]


class StaticJWKS:
    """A fixed JWK Set, e.g. loaded from a file or for tests."""

    def __init__(self, jwks: Mapping[str, Any]) -> None:
        self._keys = _key_list(jwks)

    async def get_key(self, kid: str | None, alg: str) -> jwt.PyJWK:
        key = _select(self._keys, kid, alg)
        if key is None:
            raise AuthError.invalid_token("the token was signed with an unknown key")
        return key


#: Fetches a URL and returns the body; raises :class:`OSError` on failure.
Fetcher = Callable[[str], Awaitable[bytes]]


def _fetch_sync(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(url, headers={"accept": "application/json"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        body: bytes = response.read(MAX_DOCUMENT_BYTES + 1)
    if len(body) > MAX_DOCUMENT_BYTES:
        raise OSError(f"{url} returned more than {MAX_DOCUMENT_BYTES} bytes")
    return body


async def https_fetch(url: str, timeout: float = 5.0) -> bytes:
    """The default :data:`Fetcher`: a ``GET`` over HTTPS only, run in a worker thread."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise OSError(f"refusing to fetch keys over a non-https URL: {url}")
    return await asyncio.to_thread(_fetch_sync, url, timeout)


class RemoteJWKS:
    """The issuer's JWK Set, fetched over HTTPS and cached.

    Give ``jwks_url`` directly, or ``issuer`` to find it through OpenID Connect Discovery
    (``<issuer>/.well-known/openid-configuration``; its ``issuer`` must match exactly).
    The set is refreshed after ``cache_seconds``, and early when a token names an unknown
    ``kid`` (so key rotation works) — but at most once per ``min_refresh_seconds``, so
    tokens with made-up key ids cannot flood the identity provider. If a refresh fails,
    the cached keys stay in use.
    """

    def __init__(
        self,
        jwks_url: str | None = None,
        *,
        issuer: str | None = None,
        fetch: Fetcher = https_fetch,
        cache_seconds: float = 300.0,
        min_refresh_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (jwks_url is None) == (issuer is None):
            raise ValueError("pass exactly one of jwks_url or issuer")
        self._jwks_url = jwks_url
        self._issuer = issuer
        self._fetch = fetch
        self._cache_seconds = cache_seconds
        self._min_refresh_seconds = min_refresh_seconds
        self._clock = clock
        self._keys: list[dict[str, Any]] | None = None
        self._fetched_at = float("-inf")
        self._lock = asyncio.Lock()

    async def get_key(self, kid: str | None, alg: str) -> jwt.PyJWK:
        age = self._clock() - self._fetched_at
        if self._keys is None or age >= self._cache_seconds:
            await self._refresh(force=False)
        key = _select(self._keys or [], kid, alg)
        if key is None and await self._refresh(force=True):
            key = _select(self._keys or [], kid, alg)
        if key is None:
            raise AuthError.invalid_token("the token was signed with an unknown key")
        return key

    async def _refresh(self, *, force: bool) -> bool:
        """Re-fetch the key set; returns ``True`` if fresh keys were loaded."""
        async with self._lock:
            age = self._clock() - self._fetched_at
            if age < (self._min_refresh_seconds if force else self._cache_seconds):
                return False  # someone else just refreshed, or we refreshed too recently
            self._fetched_at = self._clock()
            try:
                url = self._jwks_url or await self._discover()
                self._keys = _key_list(json.loads(await self._fetch(url)))
            except (OSError, ValueError) as exc:
                log.warning("cannot load signing keys: %s", exc)
                if self._keys is None:
                    raise AuthError(
                        503, None, "the token signing keys are unavailable; retry later"
                    ) from exc
                return False
            return True

    async def _discover(self) -> str:
        assert self._issuer is not None  # noqa: S101 - guaranteed by __init__
        url = self._issuer.rstrip("/") + "/.well-known/openid-configuration"
        config = json.loads(await self._fetch(url))
        if not isinstance(config, dict) or config.get("issuer") != self._issuer:
            raise ValueError(f"discovery document at {url} is for a different issuer")
        jwks_url = config.get("jwks_uri")
        if not isinstance(jwks_url, str):
            raise ValueError(f"discovery document at {url} has no jwks_uri")
        self._jwks_url = jwks_url
        return jwks_url


# ---------------------------------------------------------------------- authenticator


class Authenticator(Protocol):
    """Turns a bearer token into a :class:`Principal` or raises :class:`AuthError`."""

    async def authenticate(self, token: str) -> Principal: ...


def _scopes(claims: Mapping[str, Any]) -> frozenset[str]:
    raw = claims.get("scope", claims.get("scp"))
    if isinstance(raw, str):
        return frozenset(raw.split())
    if isinstance(raw, list):
        return frozenset(s for s in raw if isinstance(s, str))
    return frozenset()


class JWTAuthenticator:
    """Verifies JWT access tokens from one issuer for one audience.

    ``keys`` is where signing keys come from — typically ``RemoteJWKS(issuer=issuer)``.
    ``algorithms`` must be a subset of :data:`DEFAULT_ALGORITHMS`. ``leeway`` is the
    allowed clock skew in seconds.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        keys: KeySource,
        algorithms: Collection[str] = DEFAULT_ALGORITHMS,
        leeway: float = 30.0,
    ) -> None:
        unsupported = set(algorithms) - _ASYMMETRIC
        if unsupported or not algorithms:
            raise ValueError(f"unsupported algorithms: {sorted(unsupported) or 'none given'}")
        if not issuer or not audience:
            raise ValueError("issuer and audience are required")
        self.issuer = issuer
        self.audience = audience
        self.keys = keys
        self.algorithms = frozenset(algorithms)
        self.leeway = leeway

    async def authenticate(self, token: str) -> Principal:
        if len(token) > MAX_TOKEN_LENGTH:
            raise AuthError.invalid_token("the access token is too long")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError.invalid_token("the access token is not a JWT") from None
        alg = header.get("alg")
        kid = header.get("kid")
        if alg not in self.algorithms:
            raise AuthError.invalid_token("the token's signing algorithm is not allowed")
        if kid is not None and not isinstance(kid, str):
            raise AuthError.invalid_token()
        key = await self.keys.get_key(kid, alg)
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[alg],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            raise AuthError.invalid_token("the access token has expired") from None
        except jwt.PyJWTError as exc:
            log.debug("rejected token: %s", exc)
            raise AuthError.invalid_token() from None
        subject = claims["sub"]
        if not isinstance(subject, str) or not subject:
            raise AuthError.invalid_token("the token's subject is missing")
        return Principal(subject, self.issuer, _scopes(claims), claims)
