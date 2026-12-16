"""Tests for bearer-token authentication in the audit service."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from starlette.testclient import TestClient

from tamper_evident_audit.service import (
    SCOPE_READ,
    SCOPE_WRITE,
    AuthError,
    JWTAuthenticator,
    MemoryEventStore,
    RemoteJWKS,
    StaticJWKS,
    create_app,
)
from tamper_evident_audit.service.auth import bearer_token

ISSUER = "https://idp.example.test/realms/main"
AUDIENCE = "audit-service"

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
ED_KEY = ed25519.Ed25519PrivateKey.generate()


def public_jwk(private: Any, kid: str, **extra: Any) -> dict[str, Any]:
    if isinstance(private, rsa.RSAPrivateKey):
        family = "RS256"
    elif isinstance(private, ec.EllipticCurvePrivateKey):
        family = "ES256"
    else:
        family = "EdDSA"
    data = jwt.get_algorithm_by_name(family).to_jwk(private.public_key(), as_dict=True)
    return {**data, "kid": kid, "use": "sig", **extra}


JWKS = {
    "keys": [
        public_jwk(RSA_KEY, "rsa-1"),
        public_jwk(EC_KEY, "ec-1"),
        public_jwk(ED_KEY, "ed-1"),
    ]
}


def make_token(
    *,
    key: Any = RSA_KEY,
    alg: str = "RS256",
    kid: str | None = "rsa-1",
    scope: Any = SCOPE_WRITE,
    scope_claim: str = "scope",
    drop: tuple[str, ...] = (),
    **claims: Any,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "svc-files",
        "iat": now,
        "exp": now + 300,
        scope_claim: scope,
        **claims,
    }
    for name in drop:
        payload.pop(name, None)
    headers = {"kid": kid} if kid is not None else {}
    return jwt.encode(payload, key, algorithm=alg, headers=headers)


def authenticator(keys: Any = None, **kwargs: Any) -> JWTAuthenticator:
    return JWTAuthenticator(
        issuer=ISSUER, audience=AUDIENCE, keys=keys or StaticJWKS(JWKS), **kwargs
    )


def authenticate(token: str, auth: JWTAuthenticator | None = None) -> Any:
    return asyncio.run((auth or authenticator()).authenticate(token))


def rejection(token: str, auth: JWTAuthenticator | None = None) -> AuthError:
    with pytest.raises(AuthError) as info:
        authenticate(token, auth)
    return info.value


# ------------------------------------------------------------------ the authenticator


@pytest.mark.parametrize(
    ("key", "alg", "kid"),
    [(RSA_KEY, "RS256", "rsa-1"), (RSA_KEY, "PS256", "rsa-1"), (EC_KEY, "ES256", "ec-1")]
    + [(ED_KEY, "EdDSA", "ed-1")],
)
def test_valid_tokens_are_accepted(key: Any, alg: str, kid: str) -> None:
    principal = authenticate(make_token(key=key, alg=alg, kid=kid))
    assert principal.subject == "svc-files"
    assert principal.issuer == ISSUER
    assert principal.scopes == {SCOPE_WRITE}
    assert principal.claims["aud"] == AUDIENCE


def test_scopes_come_from_scope_or_scp() -> None:
    both = make_token(scope=f"{SCOPE_WRITE} {SCOPE_READ} other")
    assert authenticate(both).scopes == {SCOPE_WRITE, SCOPE_READ, "other"}
    as_list = make_token(scope=[SCOPE_READ, 7], scope_claim="scp")
    assert authenticate(as_list).scopes == {SCOPE_READ}
    assert authenticate(make_token(drop=("scope",))).scopes == frozenset()


def test_audience_may_be_a_list() -> None:
    principal = authenticate(make_token(aud=["other", AUDIENCE]))
    assert principal.subject == "svc-files"


@pytest.mark.parametrize(
    "token_kwargs",
    [
        {"iss": "https://evil.example.test"},
        {"aud": "another-service"},
        {"exp": int(time.time()) - 3600},
        {"nbf": int(time.time()) + 3600},
        {"drop": ("exp",)},
        {"drop": ("sub",)},
        {"drop": ("aud",)},
        {"sub": ""},
    ],
)
def test_bad_claims_are_rejected(token_kwargs: dict[str, Any]) -> None:
    error = rejection(make_token(**token_kwargs))
    assert (error.status, error.error) == (401, "invalid_token")


def test_expired_token_says_so() -> None:
    error = rejection(make_token(exp=int(time.time()) - 3600))
    assert "expired" in error.description


def test_leeway_tolerates_small_clock_skew() -> None:
    token = make_token(exp=int(time.time()) - 5)
    assert authenticate(token).subject == "svc-files"
    rejection(token, authenticator(leeway=0))


def test_forged_signature_is_rejected() -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert rejection(make_token(key=other)).error == "invalid_token"


def test_tampered_payload_is_rejected() -> None:
    header, payload, signature = make_token().split(".")
    claims = json.loads(jwt.utils.base64url_decode(payload))
    claims["sub"] = "someone-else"
    forged = jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()
    assert rejection(f"{header}.{forged}.{signature}").error == "invalid_token"


def test_unsigned_and_hmac_tokens_are_rejected() -> None:
    unsigned = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": "x"}, None, algorithm="none")
    assert rejection(unsigned).error == "invalid_token"
    # The classic confusion attack: HMAC "signed" with the RSA public key's bytes.
    # (PyJWT refuses to build such a token, so it is assembled by hand.)
    secret = RSA_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    forged = with_header(make_token(), {"alg": "HS256", "kid": "rsa-1"})
    signing_input = forged.rsplit(".", 1)[0]
    mac = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    forged = f"{signing_input}.{jwt.utils.base64url_encode(mac).decode()}"
    assert rejection(forged).error == "invalid_token"


def with_header(token: str, header: dict[str, Any]) -> str:
    """``token`` with its header replaced (the signature no longer matches)."""
    _, payload, signature = token.split(".")
    encoded = jwt.utils.base64url_encode(json.dumps(header).encode()).decode()
    return f"{encoded}.{payload}.{signature}"


def test_algorithm_must_fit_the_key() -> None:
    # ES256 header pointing at the RSA key.
    token = make_token(key=EC_KEY, alg="ES256", kid="rsa-1")
    assert rejection(token).error == "invalid_token"


def test_ec_curve_must_fit_the_algorithm() -> None:
    p384 = ec.generate_private_key(ec.SECP384R1())
    keys = StaticJWKS({"keys": [public_jwk(p384, "ec-384")]})
    token = make_token(key=p384, alg="ES384", kid="ec-384")
    assert authenticate(token, authenticator(keys)).subject == "svc-files"
    # The same P-384 key claimed as ES256 is refused before any signature check.
    bad = with_header(token, {"alg": "ES256", "kid": "ec-384"})
    assert "does not fit" in rejection(bad, authenticator(keys)).description


@pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")
def test_weak_rsa_keys_are_rejected() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505
    keys = StaticJWKS({"keys": [public_jwk(weak, "weak")]})
    token = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "x", "exp": int(time.time()) + 60},
        weak,
        algorithm="RS256",
        headers={"kid": "weak"},
    )
    assert "weak" in rejection(token, authenticator(keys)).description


def test_key_restrictions_in_the_jwks_apply() -> None:
    keys = StaticJWKS(
        {
            "keys": [
                public_jwk(RSA_KEY, "enc-only", use="enc"),
                public_jwk(RSA_KEY, "ps-only", alg="PS256"),
            ]
        }
    )
    auth = authenticator(keys)
    rejection(make_token(kid="enc-only"), auth)
    rejection(make_token(kid="ps-only", alg="RS256"), auth)
    assert authenticate(make_token(kid="ps-only", alg="PS256"), auth).subject == "svc-files"


def test_unknown_kid_and_missing_kid() -> None:
    assert "unknown key" in rejection(make_token(kid="nope")).description
    # Without a kid the only key in the set is used; with several it is ambiguous.
    single = authenticator(StaticJWKS({"keys": [public_jwk(RSA_KEY, "rsa-1")]}))
    assert authenticate(make_token(kid=None), single).subject == "svc-files"
    rejection(make_token(kid=None))


def test_garbage_and_oversized_tokens() -> None:
    assert rejection("not-a-jwt").error == "invalid_token"
    assert "too long" in rejection("a" * 20000).description


def test_algorithm_allowlist() -> None:
    auth = authenticator(algorithms=["ES256"])
    assert "algorithm" in rejection(make_token(), auth).description
    with pytest.raises(ValueError, match="unsupported"):
        authenticator(algorithms=["HS256"])
    with pytest.raises(ValueError):
        authenticator(algorithms=[])


# ------------------------------------------------------------------------- remote keys


class FakeFetch:
    def __init__(self, documents: dict[str, Any]) -> None:
        self.documents = documents
        self.calls: list[str] = []

    async def __call__(self, url: str) -> bytes:
        self.calls.append(url)
        document = self.documents.get(url)
        if isinstance(document, Exception):
            raise document
        if document is None:
            raise OSError(f"404 {url}")
        return json.dumps(document).encode()


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


DISCOVERY = f"{ISSUER}/.well-known/openid-configuration"
JWKS_URL = f"{ISSUER}/keys"


def test_remote_jwks_discovers_and_caches() -> None:
    fetch = FakeFetch({DISCOVERY: {"issuer": ISSUER, "jwks_uri": JWKS_URL}, JWKS_URL: JWKS})
    clock = Clock()
    auth = authenticator(RemoteJWKS(issuer=ISSUER, fetch=fetch, clock=clock))
    for _ in range(3):
        authenticate(make_token(), auth)
    assert fetch.calls == [DISCOVERY, JWKS_URL]
    clock.now += 301  # cache expired: keys are fetched again, discovery is not
    authenticate(make_token(), auth)
    assert fetch.calls == [DISCOVERY, JWKS_URL, JWKS_URL]


def test_remote_jwks_picks_up_rotated_keys_with_rate_limit() -> None:
    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fetch = FakeFetch({JWKS_URL: JWKS})
    clock = Clock()
    auth = authenticator(RemoteJWKS(JWKS_URL, fetch=fetch, clock=clock))
    authenticate(make_token(), auth)
    fetch.documents[JWKS_URL] = {"keys": [*JWKS["keys"], public_jwk(new_key, "rsa-2")]}
    rotated = make_token(key=new_key, kid="rsa-2")
    rejection(rotated, auth)  # too soon after the last fetch to refresh again
    assert len(fetch.calls) == 1
    clock.now += 31
    assert authenticate(rotated, auth).subject == "svc-files"
    assert len(fetch.calls) == 2
    for _ in range(5):  # made-up kids do not cause a fetch each
        rejection(make_token(kid=f"bogus-{uuid.uuid4()}"), auth)
    assert len(fetch.calls) == 2


def test_remote_jwks_keeps_cached_keys_when_refresh_fails() -> None:
    fetch = FakeFetch({JWKS_URL: JWKS})
    clock = Clock()
    auth = authenticator(RemoteJWKS(JWKS_URL, fetch=fetch, clock=clock))
    authenticate(make_token(), auth)
    fetch.documents[JWKS_URL] = OSError("down")
    clock.now += 1000
    assert authenticate(make_token(), auth).subject == "svc-files"


def test_remote_jwks_unavailable_at_start_is_503() -> None:
    auth = authenticator(RemoteJWKS(JWKS_URL, fetch=FakeFetch({})))
    assert rejection(make_token(), auth).status == 503


def test_discovery_must_name_the_same_issuer() -> None:
    fetch = FakeFetch({DISCOVERY: {"issuer": "https://other.test", "jwks_uri": JWKS_URL}})
    auth = authenticator(RemoteJWKS(issuer=ISSUER, fetch=fetch))
    assert rejection(make_token(), auth).status == 503
    assert JWKS_URL not in fetch.calls


def test_remote_jwks_arguments() -> None:
    with pytest.raises(ValueError):
        RemoteJWKS()
    with pytest.raises(ValueError):
        RemoteJWKS(JWKS_URL, issuer=ISSUER)


def test_default_fetch_refuses_plain_http() -> None:
    from tamper_evident_audit.service.auth import https_fetch

    with pytest.raises(OSError, match="non-https"):
        asyncio.run(https_fetch("http://idp.example.test/keys"))


# ------------------------------------------------------------------------ header parsing


def test_bearer_token_parsing() -> None:
    assert bearer_token("Bearer abc.def.ghi") == "abc.def.ghi"
    assert bearer_token("bearer   abc") == "abc"
    for missing in (None, "", "  "):
        with pytest.raises(AuthError) as info:
            bearer_token(missing)
        assert (info.value.status, info.value.error) == (401, None)
    for bad in ("Basic dXNlcjpwYXNz", "Bearer", "Bearer a b"):
        with pytest.raises(AuthError) as info:
            bearer_token(bad)
        assert (info.value.status, info.value.error) == (400, "invalid_request")


def test_challenge_header() -> None:
    assert AuthError.missing().challenge() == 'Bearer realm="audit"'
    header = AuthError.insufficient_scope(SCOPE_WRITE).challenge()
    assert 'error="insufficient_scope"' in header and f'scope="{SCOPE_WRITE}"' in header
    unsafe = AuthError.invalid_token('say "hi"\\\n').challenge()
    assert unsafe.endswith('error_description="say hi"')


# ------------------------------------------------------------------------------ the app


def event() -> dict[str, Any]:
    return {
        "event_id": str(uuid.uuid4()),
        "occurred_at": "2024-05-01T08:30:00Z",
        "actor": {"type": "service", "id": "svc-files"},
        "action": "document.delete",
        "resource": {"type": "document", "id": "doc-1"},
        "outcome": "success",
        "context": {"source": "files-api"},
    }


@pytest.fixture
def store() -> MemoryEventStore:
    return MemoryEventStore()


@pytest.fixture
def client(store: MemoryEventStore) -> Iterator[TestClient]:
    with TestClient(create_app(store, authenticator=authenticator())) as test_client:
        yield test_client


def post(client: TestClient, token: str | None = None, header: str | None = None) -> Any:
    headers = {}
    if header is not None:
        headers["authorization"] = header
    elif token is not None:
        headers["authorization"] = f"Bearer {token}"
    return client.post("/v1/events", json=event(), headers=headers)


def test_app_accepts_a_writer(client: TestClient, store: MemoryEventStore) -> None:
    assert post(client, make_token()).status_code == 201
    assert len(store.entries) == 1


def test_app_requires_a_token(client: TestClient, store: MemoryEventStore) -> None:
    response = post(client)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == 'Bearer realm="audit"'
    assert response.headers["content-type"].startswith("application/problem+json")
    assert store.entries == []


def test_app_rejects_invalid_tokens(client: TestClient, store: MemoryEventStore) -> None:
    response = post(client, make_token(aud="someone-else"))
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert response.json()["status"] == 401
    assert post(client, header="Basic dXNlcjpwYXNz").status_code == 400
    assert store.entries == []


def test_app_requires_the_write_scope(client: TestClient, store: MemoryEventStore) -> None:
    response = post(client, make_token(scope=SCOPE_READ))
    assert response.status_code == 403
    assert f'scope="{SCOPE_WRITE}"' in response.headers["www-authenticate"]
    assert store.entries == []


def test_app_checks_auth_before_reading_the_body(client: TestClient) -> None:
    response = client.post(
        "/v1/events", content=b"x" * 200_000, headers={"content-type": "application/json"}
    )
    assert response.status_code == 401


def test_app_reports_unavailable_keys_as_503(store: MemoryEventStore) -> None:
    auth = authenticator(RemoteJWKS(JWKS_URL, fetch=FakeFetch({})))
    with TestClient(create_app(store, authenticator=auth)) as test_client:
        response = post(test_client, make_token())
    assert response.status_code == 503
    assert "www-authenticate" not in response.headers


# --------------------------------------------------------------------------------- CLI


def test_cli_requires_auth_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    from tamper_evident_audit.service.__main__ import _parse_args, build_authenticator

    for name in ("AUDIT_OIDC_ISSUER", "AUDIT_OIDC_AUDIENCE", "AUDIT_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)
    db = ["--database-url", "postgresql://h/db"]
    with pytest.raises(SystemExit):
        _parse_args(db)
    with pytest.raises(SystemExit):
        _parse_args([*db, "--oidc-issuer", ISSUER])
    with pytest.raises(SystemExit):
        _parse_args([*db, "--insecure-no-auth", "--oidc-issuer", ISSUER])
    assert build_authenticator(_parse_args([*db, "--insecure-no-auth"])) is None

    args = _parse_args([*db, "--oidc-issuer", ISSUER, "--oidc-audience", AUDIENCE])
    auth = build_authenticator(args)
    assert isinstance(auth, JWTAuthenticator)
    assert (auth.issuer, auth.audience) == (ISSUER, AUDIENCE)

    monkeypatch.setenv("AUDIT_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("AUDIT_OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("AUDIT_JWKS_URL", JWKS_URL)
    assert isinstance(build_authenticator(_parse_args(db)), JWTAuthenticator)
