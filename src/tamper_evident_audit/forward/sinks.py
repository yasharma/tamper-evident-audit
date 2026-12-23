"""Destinations for forwarded entries: syslog (UDP, TCP, TLS) and HTTP.

Every sink checks its destination against an :class:`~.allowlist.EgressAllowlist` when
it is created and again before each connection.

Syslog URLs are ``udp://HOST[:PORT]`` (RFC 5426, default port 514), ``tcp://HOST[:PORT]``
(RFC 6587 octet-counting framing, default 514) and ``tls://HOST[:PORT]`` (RFC 5425,
default 6514). Plain syslog has no acknowledgements: a message the receiver loses after
the send succeeded is not resent. Use TLS or TCP over UDP, and HTTP where the SIEM
offers it.

The HTTP sink ``POST``\\ s a batch of records as JSON Lines (``application/x-ndjson``) or
as one JSON array, and treats only a ``2xx`` answer as delivered. It never follows
redirects and ignores proxy environment variables, so traffic goes only to the
allowlisted host.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any, Literal, Protocol

from ..canonical import canonicalize
from .allowlist import EgressAllowlist
from .formats import (
    DEFAULT_APP_NAME,
    DEFAULT_SD_ID,
    FACILITY_LOG_AUDIT,
    check_syslog_options,
    syslog_message,
)

__all__ = ["HttpSink", "Sink", "SinkError", "SyslogSink"]

_SYSLOG_PORTS = {"udp": 514, "tcp": 514, "tls": 6514}
Record = Mapping[str, Any]


class SinkError(Exception):
    """Raised when a batch could not be delivered (unreachable, refused, timed out)."""


class Sink(Protocol):
    """Where forwarded records go."""

    def send(self, records: Sequence[Record]) -> None:
        """Deliver ``records`` in order, or raise :class:`SinkError`."""
        ...

    def close(self) -> None:
        """Release any open connection."""
        ...


def _host_port(url: str, default_port: int) -> tuple[str, int]:
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"URL {url!r} has no host")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"URL {url!r} must not contain credentials")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"URL {url!r} has an invalid port") from exc
    return parts.hostname, port or default_port


class SyslogSink:
    """Sends each record as an RFC 5424 message over UDP, TCP or TLS.

    TCP and TLS keep one connection open across batches and reconnect after an error.
    ``ssl_context`` defaults to :func:`ssl.create_default_context` (system trust store,
    hostname checked).
    """

    def __init__(
        self,
        url: str,
        *,
        allowlist: EgressAllowlist,
        hostname: str,
        app_name: str = DEFAULT_APP_NAME,
        facility: int = FACILITY_LOG_AUDIT,
        sd_id: str = DEFAULT_SD_ID,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
    ) -> None:
        scheme = urllib.parse.urlsplit(url).scheme
        if scheme not in _SYSLOG_PORTS:
            raise ValueError(f"syslog URL must be udp://, tcp:// or tls://, not {url!r}")
        self.transport: Literal["udp", "tcp", "tls"] = scheme  # type: ignore[assignment]
        self.host, self.port = _host_port(url, _SYSLOG_PORTS[scheme])
        self._allowlist = allowlist
        allowlist.check(self.host, self.port)
        check_syslog_options(facility, sd_id)
        self._hostname = hostname
        self._app_name = app_name
        self._facility = facility
        self._sd_id = sd_id
        self._ssl = ssl_context
        self._timeout = timeout
        self._sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        self._allowlist.check(self.host, self.port)
        if self.transport == "udp":
            family, kind, proto, _, address = socket.getaddrinfo(
                self.host, self.port, type=socket.SOCK_DGRAM
            )[0]
            sock = socket.socket(family, kind, proto)
            sock.settimeout(self._timeout)
            sock.connect(address)
            return sock
        sock = socket.create_connection((self.host, self.port), timeout=self._timeout)
        if self.transport == "tls":
            context = self._ssl or ssl.create_default_context()
            try:
                return context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
        return sock

    def send(self, records: Sequence[Record]) -> None:
        """Send one message per record; see :class:`Sink`."""
        messages = [
            syslog_message(
                r,
                hostname=self._hostname,
                app_name=self._app_name,
                facility=self._facility,
                sd_id=self._sd_id,
            )
            for r in records
        ]
        try:
            if self._sock is None:
                self._sock = self._connect()
            if self.transport == "udp":
                for message in messages:
                    self._sock.send(message)
            else:
                self._sock.sendall(b"".join(b"%d %s" % (len(m), m) for m in messages))
        except (OSError, ssl.SSLError) as exc:
            self.close()
            raise SinkError(
                f"cannot send to syslog {self.transport}://{self.host}:{self.port}: {exc}"
            ) from exc

    def close(self) -> None:
        """Close the connection, if open."""
        if self._sock is not None:
            self._sock.close()
            self._sock = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a 3xx answer is raised as an ``HTTPError``."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class HttpSink:
    """``POST``\\ s each batch to an HTTP(S) collector.

    ``token`` is sent as a bearer token; ``headers`` adds or overrides request headers
    (e.g. a collector-specific authorization scheme). ``batch_format`` is ``"ndjson"``
    (one canonical JSON record per line) or ``"json"`` (a JSON array).
    """

    def __init__(
        self,
        url: str,
        *,
        allowlist: EgressAllowlist,
        token: str | None = None,
        headers: Mapping[str, str] | None = None,
        batch_format: Literal["ndjson", "json"] = "ndjson",
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
    ) -> None:
        scheme = urllib.parse.urlsplit(url).scheme
        if scheme not in ("http", "https"):
            raise ValueError(f"HTTP sink URL must be http or https, not {url!r}")
        if batch_format not in ("ndjson", "json"):
            raise ValueError("batch_format must be 'ndjson' or 'json'")
        self.url = url
        self.host, self.port = _host_port(url, 443 if scheme == "https" else 80)
        self._allowlist = allowlist
        allowlist.check(self.host, self.port)
        self._headers = {
            "content-type": (
                "application/x-ndjson" if batch_format == "ndjson" else "application/json"
            ),
            "user-agent": "tamper-evident-audit-forwarder",
        }
        if token:
            self._headers["authorization"] = f"Bearer {token}"
        self._headers.update({k.lower(): v for k, v in (headers or {}).items()})
        self._format = batch_format
        self._timeout = timeout
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        ]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        self._opener = urllib.request.build_opener(*handlers)

    def _body(self, records: Sequence[Record]) -> bytes:
        if self._format == "ndjson":
            return b"".join(canonicalize(dict(r)) + b"\n" for r in records)
        return json.dumps(list(records), separators=(",", ":"), ensure_ascii=False).encode()

    def send(self, records: Sequence[Record]) -> None:
        """``POST`` the batch; see :class:`Sink`."""
        self._allowlist.check(self.host, self.port)
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url, data=self._body(records), headers=self._headers, method="POST"
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            raise SinkError(f"HTTP collector {self.url} answered {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise SinkError(f"cannot reach HTTP collector {self.url}: {exc}") from exc
        if not 200 <= status < 300:
            raise SinkError(f"HTTP collector {self.url} answered {status}")

    def close(self) -> None:
        """Nothing to release; each batch is its own request."""
