"""Client library: send audit events to the audit service with :meth:`AuditClient.emit`.

The client needs only the standard library::

    from tamper_evident_audit.client import AuditClient

    audit = AuditClient("https://audit.example.internal", source="files-api")
    receipt = audit.emit(
        "document.delete",
        actor={"type": "user", "id": "u-123"},
        resource={"type": "document", "id": "doc-42"},
    )
    receipt.link.entry_hash  # where the event sits in the chain

What it does for each event:

* masks secrets and personal data in ``details`` (see :mod:`tamper_evident_audit.masking`);
* builds and validates an :class:`~tamper_evident_audit.schema.AuditEvent` locally, filling
  in a fresh ``event_id`` and ``occurred_at`` unless given, so schema mistakes raise
  :class:`~tamper_evident_audit.errors.ValidationError` before anything is sent;
* sends its RFC 8785 canonical JSON to ``POST /v1/events``;
* retries network failures and transient answers (``408``, ``425``, ``429``, ``5xx``) with
  capped exponential backoff and full jitter, honouring ``Retry-After``. Every attempt
  carries the same ``event_id``, so the service stores the event at most once;
* checks the returned chain link: its ``event_digest`` must equal the digest computed
  locally and its ``entry_hash`` must match its other fields.

``emit`` blocks until the event is stored or delivery has definitely failed. For delivery
that survives crashes and outages, see :mod:`tamper_evident_audit.outbox`.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.client import HTTPException
from typing import Any, Protocol

from .canonical import canonicalize
from .chain import ChainLink, entry_hash, event_digest
from .errors import FieldError
from .masking import DEFAULT_MASKER, Masker
from .schema import Actor, AuditEvent, Context, Outcome, Resource

__all__ = [
    "RETRYABLE_STATUSES",
    "AuditClient",
    "DeliveryFailed",
    "EmitError",
    "EventRejected",
    "HttpResponse",
    "InvalidReceipt",
    "Receipt",
    "TokenError",
    "TokenProvider",
    "Transport",
    "Unauthorized",
    "build_event",
    "urllib_transport",
]

#: HTTP statuses that mean "try again later" rather than "this event is wrong".
RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})

#: Largest response body the default transport will read.
MAX_RESPONSE_BYTES = 1024 * 1024

EVENTS_PATH = "/v1/events"


# --------------------------------------------------------------------------- errors


class EmitError(Exception):
    """Base class for failures to deliver an event."""


class EventRejected(EmitError):
    """The service refused the event (a ``4xx`` answer); retrying will not help.

    ``status`` is the HTTP status, ``title`` and ``detail`` come from the RFC 9457
    problem details when the service sent them, and ``errors`` lists field problems
    (for ``422``). A ``409`` means the ``event_id`` already holds a different event.
    """

    def __init__(
        self, status: int, title: str, detail: str, errors: tuple[FieldError, ...] = ()
    ) -> None:
        self.status = status
        self.title = title
        self.detail = detail
        self.errors = errors
        message = f"{status} {title}" + (f": {detail}" if detail else "")
        if errors:
            message += " (" + "; ".join(str(e) for e in errors) + ")"
        super().__init__(message)


class DeliveryFailed(EmitError):
    """No attempt succeeded; the event may or may not have been stored.

    Resending the same event later is safe: the service deduplicates by ``event_id``.
    """

    def __init__(self, event_id: str, attempts: int, reason: str) -> None:
        self.event_id = event_id
        self.attempts = attempts
        self.reason = reason
        plural = "s" if attempts != 1 else ""
        super().__init__(
            f"event {event_id} not delivered after {attempts} attempt{plural}: {reason}"
        )


class InvalidReceipt(EmitError):
    """The service answered success, but its chain link does not fit the event sent."""


class Unauthorized(EventRejected):
    """The service refused the caller, not the event: ``401`` (no valid token) or ``403``
    (the token lacks the ``audit.write`` scope), or no access token could be obtained.

    The event itself may be fine, so it is worth sending again once credentials are fixed.
    """


class TokenError(Exception):
    """A token provider cannot get an access token and retrying will not help (e.g. the
    client credentials were refused). Transient failures are raised as :class:`OSError`.
    """


class TokenProvider(Protocol):
    """Returns a current access token for ``Authorization: Bearer``.

    Raise :class:`OSError` for transient failures and :class:`TokenError` for permanent
    ones. If the provider also has an ``invalidate()`` method, the client calls it when
    the service answers ``401``, then retries once with a fresh token.
    """

    def __call__(self) -> str: ...


# ------------------------------------------------------------------------ transport


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """A minimal HTTP response. Header names are lowercase."""

    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


class Transport(Protocol):
    """Sends one ``POST``. Network failures must be raised as :class:`OSError`."""

    def __call__(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface redirects as errors: following one would turn the POST into a GET."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def urllib_transport(
    url: str, body: bytes, headers: Mapping[str, str], timeout: float
) -> HttpResponse:
    """The default :class:`Transport`, built on :mod:`urllib.request`."""
    # AuditClient only builds http(s) URLs, so urllib's file:/ftp: handlers are unreachable.
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310
    try:
        with _opener.open(request, timeout=timeout) as response:
            return HttpResponse(
                response.status,
                response.read(MAX_RESPONSE_BYTES),
                {k.lower(): v for k, v in response.headers.items()},
            )
    except urllib.error.HTTPError as exc:
        with exc:
            return HttpResponse(
                exc.code,
                exc.read(MAX_RESPONSE_BYTES),
                {k.lower(): v for k, v in exc.headers.items()},
            )
    except HTTPException as exc:  # malformed response, dropped connection mid-reply
        raise ConnectionError(f"bad HTTP response: {exc}") from exc


# ------------------------------------------------------------------------- receipts


@dataclass(frozen=True, slots=True)
class Receipt:
    """Proof of delivery: the stored event's chain link.

    ``created`` is ``False`` when the service already held this exact event (for
    example after a retry whose first attempt had in fact succeeded).
    """

    event_id: str
    link: ChainLink
    created: bool


def _parse_receipt(event: AuditEvent, response: HttpResponse) -> Receipt:
    try:
        data = json.loads(response.body)
        link = ChainLink(
            data["sequence"], data["prev_hash"], data["event_digest"], data["entry_hash"]
        )
        returned_id = data["event_id"]
    except (ValueError, TypeError, KeyError) as exc:
        raise InvalidReceipt(f"unreadable success response: {exc!r}") from None
    if returned_id != event.event_id:
        raise InvalidReceipt(f"receipt is for event {returned_id!r}, not {event.event_id}")
    if not isinstance(link.sequence, int) or isinstance(link.sequence, bool):
        raise InvalidReceipt("receipt sequence is not an integer")
    if link.event_digest != event_digest(event):
        raise InvalidReceipt("receipt event_digest does not match the event sent")
    try:
        expected = entry_hash(link.sequence, link.prev_hash, link.event_digest)
    except (ValueError, TypeError) as exc:
        raise InvalidReceipt(f"malformed chain link: {exc}") from None
    if link.entry_hash != expected:
        raise InvalidReceipt("receipt entry_hash does not match its link fields")
    return Receipt(event.event_id, link, created=response.status == 201)


def _rejection(response: HttpResponse) -> EventRejected:
    """Turn a ``4xx`` answer into :class:`EventRejected` (or :class:`Unauthorized` for
    ``401`` / ``403``), reading problem details if any."""
    title, detail, errors = f"HTTP {response.status}", "", ()
    try:
        problem = json.loads(response.body)
    except ValueError:
        problem = None
    if isinstance(problem, dict):
        title = str(problem.get("title") or title)
        detail = str(problem.get("detail") or "")
        raw = problem.get("errors")
        if isinstance(raw, list):
            errors = tuple(
                FieldError(str(e.get("path", "")), str(e.get("message", "")))
                for e in raw
                if isinstance(e, dict)
            )
    cls = Unauthorized if response.status in (401, 403) else EventRejected
    return cls(response.status, title, detail, errors)


def _retry_after(headers: Mapping[str, str]) -> float | None:
    """Seconds from a numeric ``Retry-After`` header; HTTP-date forms are ignored."""
    value = headers.get("retry-after", "").strip()
    return float(value) if value.isdigit() else None


# --------------------------------------------------------------------------- client


def build_event(
    action: str,
    *,
    source: str | None,
    actor: Actor | Mapping[str, Any],
    resource: Resource | Mapping[str, Any],
    outcome: Outcome | str = Outcome.SUCCESS,
    context: Context | Mapping[str, Any] | None = None,
    details: Mapping[str, Any] | None = None,
    event_id: str | uuid.UUID | None = None,
    occurred_at: datetime | None = None,
    masker: Masker | None = DEFAULT_MASKER,
) -> AuditEvent:
    """Build and validate an event with the client's defaults.

    ``context`` defaults to ``{"source": source}``; a context mapping without
    ``source`` gets ``source``. ``event_id`` defaults to a new UUID4 and ``occurred_at``
    to now (UTC). ``details`` are passed through ``masker`` first (see
    :mod:`tamper_evident_audit.masking`); ``masker=None`` sends them unmasked. Raises
    :class:`~tamper_evident_audit.errors.ValidationError`, or :class:`ValueError` when no
    source is known.
    """
    if context is None:
        if source is None:
            raise ValueError("pass context=... or give a default source=...")
        context = Context(source=source)
    elif isinstance(context, Mapping) and "source" not in context and source:
        context = {**context, "source": source}
    if details and masker is not None:
        details = masker.mask(details)
    return AuditEvent(
        event_id=str(event_id or uuid.uuid4()),
        occurred_at=occurred_at or datetime.now(UTC),
        actor=actor,  # type: ignore[arg-type]  # mappings are parsed by validation
        action=action,
        resource=resource,  # type: ignore[arg-type]
        outcome=outcome,  # type: ignore[arg-type]
        context=context,  # type: ignore[arg-type]
        details=dict(details or {}),
    )


def _user_agent() -> str:
    from . import __version__

    return f"tamper-evident-audit/{__version__}"


class AuditClient:
    """Sends events to one audit service.

    ``base_url`` is the service root (``http`` or ``https``). ``source`` becomes
    ``context.source`` for events emitted without one. ``token`` supplies a bearer access
    token for every attempt (see :class:`TokenProvider` and
    :class:`~tamper_evident_audit.oauth.ClientCredentials`); ``headers`` are added to
    every request. ``max_attempts`` bounds tries per event;
    the wait before try *n* + 1 is a random fraction of
    ``min(max_backoff, backoff * 2 ** (n - 1))`` seconds, or the server's
    ``Retry-After`` (capped at ``max_backoff``). ``transport``, ``sleep`` and ``jitter``
    (returns a float in ``[0, 1)``) exist for tests and custom HTTP stacks. ``masker``
    masks secrets and personal data in ``details`` before an event is built (see
    :mod:`tamper_evident_audit.masking`); pass ``None`` to turn masking off.

    A client holds no connections and is safe to share between threads.
    """

    def __init__(
        self,
        base_url: str,
        *,
        source: str | None = None,
        token: TokenProvider | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 5.0,
        max_attempts: int = 5,
        backoff: float = 0.2,
        max_backoff: float = 10.0,
        transport: Transport = urllib_transport,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
        masker: Masker | None = DEFAULT_MASKER,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(f"base_url must be an http(s) URL, got {base_url!r}")
        if parts.query or parts.fragment:
            raise ValueError("base_url must not have a query or fragment")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if timeout <= 0 or backoff < 0 or max_backoff < 0:
            raise ValueError("timeout must be positive and backoffs non-negative")
        if source is not None:
            Context(source=source)  # validate early
        self.url = base_url.rstrip("/") + EVENTS_PATH
        self.source = source
        self.masker = masker
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.backoff = backoff
        self.max_backoff = max_backoff
        self._headers = {
            "content-type": "application/json",
            "accept": "application/json, application/problem+json",
            "user-agent": _user_agent(),
            **{k.lower(): v for k, v in (headers or {}).items()},
        }
        self._token = token
        self._transport = transport
        self._sleep = sleep
        self._jitter = jitter

    def build_event(
        self,
        action: str,
        *,
        actor: Actor | Mapping[str, Any],
        resource: Resource | Mapping[str, Any],
        outcome: Outcome | str = Outcome.SUCCESS,
        context: Context | Mapping[str, Any] | None = None,
        details: Mapping[str, Any] | None = None,
        event_id: str | uuid.UUID | None = None,
        occurred_at: datetime | None = None,
    ) -> AuditEvent:
        """Build and validate an event, filling in the defaults :meth:`emit` uses."""
        return build_event(
            action,
            source=self.source,
            actor=actor,
            resource=resource,
            outcome=outcome,
            context=context,
            details=details,
            event_id=event_id,
            occurred_at=occurred_at,
            masker=self.masker,
        )

    def emit(
        self,
        action: str,
        *,
        actor: Actor | Mapping[str, Any],
        resource: Resource | Mapping[str, Any],
        outcome: Outcome | str = Outcome.SUCCESS,
        context: Context | Mapping[str, Any] | None = None,
        details: Mapping[str, Any] | None = None,
        event_id: str | uuid.UUID | None = None,
        occurred_at: datetime | None = None,
    ) -> Receipt:
        """Record that ``actor`` performed ``action`` on ``resource``; see :meth:`send`.

        Raises :class:`~tamper_evident_audit.errors.ValidationError` (nothing sent) if
        the arguments do not form a valid event.
        """
        event = self.build_event(
            action,
            actor=actor,
            resource=resource,
            outcome=outcome,
            context=context,
            details=details,
            event_id=event_id,
            occurred_at=occurred_at,
        )
        return self.send(event)

    def send(self, event: AuditEvent) -> Receipt:
        """Deliver a ready-made event, retrying transient failures.

        Returns a :class:`Receipt`; raises :class:`EventRejected` (:class:`Unauthorized`
        for credential problems), :class:`DeliveryFailed` or :class:`InvalidReceipt`. The
        event is sent as is: masking happens when an event is built, not here.

        With a token provider, a ``401`` answer invalidates the token and the next
        attempt follows at once with a fresh one; a second ``401`` raises.
        """
        body = canonicalize(event.to_dict())
        reason = ""
        refreshed = False
        for attempt in range(1, self.max_attempts + 1):
            retry_after: float | None = None
            try:
                headers = self._request_headers()
                response = self._transport(self.url, body, headers, self.timeout)
            except TokenError as exc:
                raise Unauthorized(401, "No access token", str(exc)) from exc
            except OSError as exc:
                reason = f"{type(exc).__name__}: {exc}"
            else:
                if response.status in (200, 201):
                    return _parse_receipt(event, response)
                if (
                    response.status == 401
                    and self._token is not None
                    and not refreshed
                    and attempt < self.max_attempts
                ):
                    refreshed = True
                    invalidate = getattr(self._token, "invalidate", None)
                    if callable(invalidate):
                        invalidate()
                    reason = "HTTP 401"
                    continue
                if response.status not in RETRYABLE_STATUSES:
                    if 400 <= response.status < 500:
                        raise _rejection(response)
                    raise DeliveryFailed(
                        event.event_id, attempt, f"unexpected HTTP {response.status}"
                    )
                reason = f"HTTP {response.status}"
                retry_after = _retry_after(response.headers)
            if attempt < self.max_attempts:
                self._sleep(self._delay(attempt, retry_after))
        raise DeliveryFailed(event.event_id, self.max_attempts, reason)

    def _request_headers(self) -> Mapping[str, str]:
        if self._token is None:
            return self._headers
        token = self._token()
        if not token or any(c.isspace() for c in token):
            raise TokenError("the token provider returned an empty or malformed token")
        return {**self._headers, "authorization": f"Bearer {token}"}

    def _delay(self, attempt: int, retry_after: float | None) -> float:
        if retry_after is not None:
            return min(retry_after, self.max_backoff)
        return self._jitter() * min(self.max_backoff, self.backoff * 2 ** (attempt - 1))
