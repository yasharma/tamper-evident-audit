"""The verifier's state file: the last link a successful run verified.

The file is small JSON::

    {"format": "tamper-evident-audit/verify-state/v1",
     "head": {"sequence": 120, "prev_hash": "…", "event_digest": "…", "entry_hash": "…"},
     "verified_at": "2026-01-31T12:00:00Z"}

An incremental run trusts this link, so keep the file where the database's owners
cannot write it. It is written atomically (temporary file, then rename).
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from ..chain import ChainLink

__all__ = ["STATE_FORMAT", "StateError", "load_state", "save_state"]

#: Value of the ``format`` field.
STATE_FORMAT = "tamper-evident-audit/verify-state/v1"


class StateError(ValueError):
    """Raised when a state file cannot be read or is not valid."""


def load_state(path: Path, *, fmt: str = STATE_FORMAT) -> ChainLink | None:
    """Return the trusted link stored at ``path``, or ``None`` if the file does not exist.

    ``fmt`` is the expected ``format`` field (other tools reuse this file layout).

    Raises :class:`StateError` if the file is unreadable, malformed, or its link's
    ``entry_hash`` does not match the rest of the link.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StateError(f"cannot read state file {path}: {exc}") from exc
    try:
        doc = json.loads(text)
        if doc.get("format") != fmt:
            raise ValueError(f"format must be {fmt!r}")
        head = doc["head"]
        link = ChainLink.create(head["sequence"], head["prev_hash"], head["event_digest"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise StateError(f"state file {path} is not valid: {exc}") from exc
    if link.entry_hash != head.get("entry_hash"):
        raise StateError(f"state file {path} is not valid: entry_hash does not match the link")
    return link


def save_state(
    path: Path, head: ChainLink, *, fmt: str = STATE_FORMAT, stamp: str = "verified_at"
) -> None:
    """Atomically write ``head`` as the trusted link to ``path``.

    ``fmt`` is written as the ``format`` field and ``stamp`` names the time field.
    """
    doc = {
        "format": fmt,
        "head": head.to_dict(),
        stamp: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    directory = path.parent if str(path.parent) else Path(".")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
