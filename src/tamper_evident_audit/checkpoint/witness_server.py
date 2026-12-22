"""A small HTTP witness server backed by a :class:`~.witness.FileWitness`.

Routes:

* ``POST /v1/checkpoints`` — submit a signed checkpoint (JSON). ``201`` stored, ``200``
  already the latest, ``409`` rollback / fork / time going backwards, ``422`` malformed
  or bad signature, ``400`` not JSON, ``413`` too large, ``401`` missing or wrong token.
* ``GET /v1/checkpoints?log_id=ID`` — every stored checkpoint (of that log, if given),
  oldest first, as ``{"checkpoints": [...]}``. Anyone may read; checkpoints are public.
* ``GET /v1/checkpoints/latest?log_id=ID`` — the newest one for ``log_id``, or ``404``.

Errors are RFC 9457 problem details. Needs the ``service`` extra (Starlette, uvicorn).
"""

from __future__ import annotations

import hmac
import json

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import CheckpointError, SignedCheckpoint
from .witness import FileWitness, WitnessConflict, WitnessRejected

__all__ = ["MAX_BODY_BYTES", "create_witness_app"]

#: Largest accepted request body; a signed checkpoint is well under 1 KiB.
MAX_BODY_BYTES = 16 * 1024
_NO_STORE = {"cache-control": "no-store"}


def _problem(status: int, title: str, detail: str, **headers: str) -> JSONResponse:
    return JSONResponse(
        {"type": "about:blank", "title": title, "status": status, "detail": detail},
        status_code=status,
        media_type="application/problem+json",
        headers={**_NO_STORE, **headers},
    )


def create_witness_app(witness: FileWitness, *, token: str | None = None) -> Starlette:
    """The witness ASGI app. With ``token``, ``POST`` needs ``Authorization: Bearer token``."""
    expected = token.encode("utf-8") if token else None

    async def submit(request: Request) -> JSONResponse:
        if expected is not None:
            given = request.headers.get("authorization", "")
            scheme, _, value = given.partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(
                value.strip().encode("utf-8"), expected
            ):
                return _problem(
                    401,
                    "Unauthorized",
                    "a valid bearer token is required",
                    **{"www-authenticate": "Bearer"},
                )
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return _problem(413, "Payload Too Large", f"limit is {MAX_BODY_BYTES} bytes")
        try:
            doc = json.loads(body)
        except ValueError:
            return _problem(400, "Bad Request", "body is not valid JSON")
        try:
            signed = SignedCheckpoint.from_dict(doc)
            stored = await run_in_threadpool(witness.submit, signed)
        except WitnessConflict as exc:
            return _problem(409, "Checkpoint Conflict", str(exc))
        except WitnessRejected as exc:
            return _problem(422, "Checkpoint Refused", str(exc))
        except CheckpointError as exc:
            return _problem(422, "Invalid Checkpoint", str(exc))
        return JSONResponse(
            {"stored": stored, "checkpoint": signed.to_dict()},
            status_code=201 if stored else 200,
            headers=_NO_STORE,
        )

    async def list_all(request: Request) -> JSONResponse:
        log_id = request.query_params.get("log_id")
        entries = await run_in_threadpool(witness.entries)
        docs = [s.to_dict() for s in entries if log_id is None or s.checkpoint.log_id == log_id]
        return JSONResponse({"checkpoints": docs}, headers=_NO_STORE)

    async def latest(request: Request) -> JSONResponse:
        log_id = request.query_params.get("log_id")
        if not log_id:
            return _problem(400, "Bad Request", "the log_id query parameter is required")
        found = await run_in_threadpool(witness.latest, log_id)
        if found is None:
            return _problem(404, "Not Found", f"no checkpoint witnessed for {log_id!r}")
        return JSONResponse(found.to_dict(), headers=_NO_STORE)

    return Starlette(
        routes=[
            Route("/v1/checkpoints", submit, methods=["POST"]),
            Route("/v1/checkpoints", list_all, methods=["GET"]),
            Route("/v1/checkpoints/latest", latest, methods=["GET"]),
        ]
    )
