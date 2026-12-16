"""Access tokens for senders: the OAuth 2.0 client credentials grant (RFC 6749 §4.4).

A service that sends audit events usually authenticates as itself, not as a user. Give
:class:`ClientCredentials` to :class:`~tamper_evident_audit.client.AuditClient`::

    from tamper_evident_audit.client import AuditClient
    from tamper_evident_audit.oauth import ClientCredentials

    token = ClientCredentials(
        "https://idp.example.internal/oauth2/token",
        client_id="files-api",
        client_secret=os.environ["AUDIT_CLIENT_SECRET"],
        scope="audit.write",
    )
    audit = AuditClient("https://audit.example.internal", source="files-api", token=token)

Tokens are cached and renewed shortly before they expire, or at once when the audit
service answers ``401``. Only the standard library is used.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.parse
from collections.abc import Callable

from .client import TokenError, Transport, urllib_transport

__all__ = ["ClientCredentials"]

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


def _check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if not parts.netloc or parts.scheme not in ("http", "https"):
        raise ValueError(f"token_url must be an http(s) URL, got {url!r}")
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK:
        raise ValueError("token_url must use https (plain http only for localhost)")


def _form_encode(value: str) -> str:
    """``application/x-www-form-urlencoded`` encoding, as RFC 6749 §2.3.1 requires."""
    return urllib.parse.quote_plus(value, safe="")


class ClientCredentials:
    """A thread-safe :class:`~tamper_evident_audit.client.TokenProvider`.

    The client authenticates to ``token_url`` with HTTP Basic (``client_secret_basic``).
    ``scope`` and ``audience`` (sent as the widely supported ``audience`` parameter,
    for providers that need it to pick the token's ``aud``) are optional. A token is
    reused until ``refresh_margin`` seconds before its ``expires_in``; tokens without
    ``expires_in`` are kept for ``default_lifetime`` seconds.

    Network failures and ``5xx`` / ``429`` answers raise :class:`OSError` (the client
    retries them); a refused request raises :class:`~tamper_evident_audit.client.TokenError`.
    """

    def __init__(
        self,
        token_url: str,
        *,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        audience: str | None = None,
        timeout: float = 5.0,
        refresh_margin: float = 30.0,
        default_lifetime: float = 60.0,
        transport: Transport = urllib_transport,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _check_url(token_url)
        if not client_id or not client_secret:
            raise ValueError("client_id and client_secret are required")
        self.token_url = token_url
        self.client_id = client_id
        self.scope = scope
        self.audience = audience
        self.timeout = timeout
        self.refresh_margin = refresh_margin
        self.default_lifetime = default_lifetime
        pair = f"{_form_encode(client_id)}:{_form_encode(client_secret)}"
        self._basic = "Basic " + base64.b64encode(pair.encode()).decode("ascii")
        self._transport = transport
        self._clock = clock
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires_at = 0.0

    def __repr__(self) -> str:  # never show the secret
        return f"ClientCredentials({self.token_url!r}, client_id={self.client_id!r})"

    def __call__(self) -> str:
        with self._lock:
            if self._token is None or self._clock() >= self._expires_at:
                self._token, lifetime = self._request()
                self._expires_at = self._clock() + max(0.0, lifetime - self.refresh_margin)
            return self._token

    def invalidate(self) -> None:
        """Forget the cached token, e.g. after the service rejected it."""
        with self._lock:
            self._token = None

    def _request(self) -> tuple[str, float]:
        form = {"grant_type": "client_credentials"}
        if self.scope:
            form["scope"] = self.scope
        if self.audience:
            form["audience"] = self.audience
        headers = {
            "authorization": self._basic,
            "content-type": "application/x-www-form-urlencoded",
            "accept": "application/json",
        }
        body = urllib.parse.urlencode(form).encode()
        response = self._transport(self.token_url, body, headers, self.timeout)
        if response.status == 429 or response.status >= 500:
            raise ConnectionError(f"token endpoint answered HTTP {response.status}")
        try:
            data = json.loads(response.body)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise TokenError(f"token endpoint answered HTTP {response.status} without JSON")
        if response.status != 200:
            error = data.get("error", "error")
            description = data.get("error_description", "")
            raise TokenError(
                f"token request refused (HTTP {response.status}): {error}"
                + (f": {description}" if description else "")
            )
        token = data.get("access_token")
        if not isinstance(token, str) or not token:
            raise TokenError("token response has no access_token")
        if str(data.get("token_type", "")).lower() != "bearer":
            raise TokenError(f"unsupported token_type {data.get('token_type')!r}")
        expires_in = data.get("expires_in")
        if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool):
            return token, float(expires_in)
        return token, self.default_lifetime
