"""The ASGI application: ``POST /v1/events``.

Responses:

* ``201 Created`` — the event was appended; the body holds its chain link.
* ``200 OK`` — the same event (same ``event_id``, identical content) was already stored;
  the body holds the existing link. Senders can therefore retry freely.
* ``400`` malformed JSON, ``413`` body too large, ``415`` not JSON, ``422`` schema
  violation, ``409`` the ``event_id`` is taken by an event with different content.

Errors use RFC 9457 problem details (``application/problem+json``); schema violations
list every problem under ``errors`` as ``{"path", "message"}`` objects.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .intake import MAX_BODY_BYTES, IntakeError, parse_event
from .store import AppendResult, EventStore, IdempotencyConflict

__all__ = ["create_app"]

log = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"


def problem(
    status: int, title: str, detail: str, errors: list[dict[str, str]] | None = None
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
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON)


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
    lifespan: Callable[[Starlette], AbstractAsyncContextManager[None]] | None = None,
) -> Starlette:
    """Build the service around ``store``.

    ``lifespan`` is passed to Starlette, e.g. to open and close a connection pool.
    """

    async def post_event(request: Request) -> JSONResponse:
        try:
            if not _is_json(request.headers.get("content-type")):
                raise IntakeError(
                    415, "Unsupported media type", "send the event as application/json"
                )
            parsed = parse_event(await _read_body(request, MAX_BODY_BYTES))
        except IntakeError as exc:
            errors = [{"path": e.path, "message": e.message} for e in exc.errors]
            return problem(exc.status, exc.title, exc.detail, errors)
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

    return Starlette(routes=[Route("/v1/events", post_event, methods=["POST"])], lifespan=lifespan)
