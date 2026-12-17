"""The ASGI application: ``POST /v1/events`` to append, ``GET`` to read.

``POST /v1/events`` responses:

* ``201 Created`` — the event was appended; the body holds its chain link.
* ``200 OK`` — the same event (same ``event_id``, identical content) was already stored;
  the body holds the existing link. Senders can therefore retry freely.
* ``400`` malformed JSON, ``413`` body too large, ``415`` not JSON, ``422`` schema
  violation, ``409`` the ``event_id`` is taken by an event with different content.
* ``401`` no valid bearer token, ``403`` the token lacks the ``audit.write`` scope (only
  when the app has an authenticator; see :mod:`.auth`).

Reading needs the ``audit.read`` scope:

* ``GET /v1/events`` — a page of events matching the filters in the query string (see
  :mod:`.query`), as ``{"events": [...], "next_cursor": ...}``; ``400`` for bad
  parameters.
* ``GET /v1/events/{event_id}`` — one event, or ``404``.

Each event is served as ``{"event", "sequence", "prev_hash", "event_digest",
"entry_hash", "recorded_at"}`` (see :meth:`.store.StoredEvent.to_dict`).

Errors use RFC 9457 problem details (``application/problem+json``); schema violations
list every problem under ``errors`` as ``{"path", "message"}`` objects.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .auth import SCOPE_READ, SCOPE_WRITE, Authenticator, AuthError, Principal, bearer_token
from .intake import MAX_BODY_BYTES, IntakeError, parse_event
from .query import encode_cursor, parse_query
from .store import AppendResult, EventStore, IdempotencyConflict

__all__ = ["create_app"]

log = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"
#: Audit records must not linger in shared caches.
_NO_STORE = {"cache-control": "no-store"}


def problem(
    status: int,
    title: str,
    detail: str,
    errors: list[dict[str, str]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """An RFC 9457 problem details response."""
    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
    }
    if errors:
        body["errors"] = errors
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON, headers=headers)


_AUTH_TITLES = {
    400: "Malformed credentials",
    401: "Unauthorized",
    403: "Forbidden",
    503: "Authentication unavailable",
}


def _auth_problem(exc: AuthError) -> JSONResponse:
    headers = {"www-authenticate": exc.challenge()} if exc.status in (400, 401, 403) else None
    title = _AUTH_TITLES.get(exc.status, "Unauthorized")
    return problem(exc.status, title, exc.description, headers=headers)


async def _authorize(
    request: Request, authenticator: Authenticator | None, scope: str
) -> Principal | None:
    """Authenticate the request and require ``scope``; ``None`` when auth is off.

    The principal is also kept in ``request.state.principal`` for handlers and logs.
    """
    if authenticator is None:
        return None
    token = bearer_token(request.headers.get("authorization"))
    principal = await authenticator.authenticate(token)
    if scope not in principal.scopes:
        raise AuthError.insufficient_scope(scope)
    request.state.principal = principal
    return principal


def _is_json(content_type: str | None) -> bool:
    if not content_type:
        return False
    media = content_type.split(";", 1)[0].strip().lower()
    return media == "application/json" or (
        media.startswith("application/") and media.endswith("+json")
    )


async def _read_body(request: Request, limit: int) -> bytes:
    """Read the body, stopping as soon as it exceeds ``limit`` bytes."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise IntakeError(413, "Request body too large", f"limit is {limit} bytes")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise IntakeError(413, "Request body too large", f"limit is {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _accepted(result: AppendResult) -> JSONResponse:
    body = {"event_id": result.event_id, **result.link.to_dict()}
    return JSONResponse(body, status_code=201 if result.created else 200)


def create_app(
    store: EventStore,
    *,
    authenticator: Authenticator | None,
    lifespan: Callable[[Starlette], AbstractAsyncContextManager[None]] | None = None,
) -> Starlette:
    """Build the service around ``store``.

    ``authenticator`` checks each request's bearer token (see :mod:`.auth`). It must be
    passed explicitly; ``None`` turns authentication off, which is only for tests or a
    fully trusted network. ``lifespan`` is passed to Starlette, e.g. to open and close
    a connection pool.
    """

    async def post_event(request: Request) -> JSONResponse:
        try:
            await _authorize(request, authenticator, SCOPE_WRITE)
        except AuthError as exc:
            return _auth_problem(exc)
        try:
            if not _is_json(request.headers.get("content-type")):
                raise IntakeError(
                    415, "Unsupported media type", "send the event as application/json"
                )
            parsed = parse_event(await _read_body(request, MAX_BODY_BYTES))
        except IntakeError as exc:
            return _intake_problem(exc)
        try:
            result = await store.append(parsed.event_id, parsed.canonical)
        except IdempotencyConflict as exc:
            return problem(
                409,
                "Event ID conflict",
                f"event {exc.event_id} was already recorded with different content",
            )
        except Exception:
            log.exception("storing event %s failed", parsed.event_id)
            return problem(503, "Storage unavailable", "the event was not stored; retry later")
        return _accepted(result)

    async def list_events(request: Request) -> JSONResponse:
        try:
            await _authorize(request, authenticator, SCOPE_READ)
        except AuthError as exc:
            return _auth_problem(exc)
        try:
            query = parse_query(request.query_params.multi_items())
        except IntakeError as exc:
            return _intake_problem(exc)
        try:
            page = await store.search(query)
        except Exception:
            log.exception("searching events failed")
            return _read_unavailable()
        last = page.events[-1].link.sequence if page.events else None
        body = {
            "events": [stored.to_dict() for stored in page.events],
            "next_cursor": encode_cursor(query, last)
            if page.has_more and last is not None
            else None,
        }
        return JSONResponse(body, headers=_NO_STORE)

    async def get_event(request: Request) -> JSONResponse:
        try:
            await _authorize(request, authenticator, SCOPE_READ)
        except AuthError as exc:
            return _auth_problem(exc)
        raw_id = request.path_params["event_id"]
        try:
            event_id = str(uuid.UUID(raw_id))
        except ValueError:
            return problem(400, "Invalid event ID", "the event ID must be a UUID")
        try:
            stored = await store.get(event_id)
        except Exception:
            log.exception("reading event %s failed", event_id)
            return _read_unavailable()
        if stored is None:
            return problem(404, "Not found", f"no event {event_id} is recorded")
        return JSONResponse(stored.to_dict(), headers=_NO_STORE)

    routes = [
        Route("/v1/events", post_event, methods=["POST"]),
        Route("/v1/events", list_events, methods=["GET"]),
        Route("/v1/events/{event_id}", get_event, methods=["GET"]),
    ]
    return Starlette(routes=routes, lifespan=lifespan)


def _intake_problem(exc: IntakeError) -> JSONResponse:
    errors = [{"path": e.path, "message": e.message} for e in exc.errors]
    return problem(exc.status, exc.title, exc.detail, errors)


def _read_unavailable() -> JSONResponse:
    return problem(503, "Storage unavailable", "the events could not be read; retry later")
