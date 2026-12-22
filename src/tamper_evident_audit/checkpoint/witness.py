"""External witnesses for signed checkpoints: an append-only file and an HTTP client.

A checkpoint kept next to the database can be deleted by whoever controls the database.
A *witness* is a store run by someone else that keeps every checkpoint it is given and
refuses ones that contradict what it already holds:

* the signature must verify against the witness's trusted public keys;
* for a given ``log_id``, the sequence may not go backwards (a *rollback*);
* the same sequence with a different entry hash is a *fork* and is refused;
* ``issued_at`` may not go backwards;
* resubmitting the latest checkpoint unchanged is accepted as a no-op.

Later, :func:`check_witnessed` checks every witnessed checkpoint against the log. If any
history covered by a witnessed checkpoint was rewritten or truncated, that fails.

:class:`FileWitness` stores checkpoints as JSON Lines (one signed checkpoint per line,
never rewritten). :class:`HttpWitness` submits them to a witness server (see
:mod:`.witness_server`) with ``POST``.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..verify import EntrySource
from . import CheckpointError, SignedCheckpoint, check_against_log, verify_checkpoint

try:  # POSIX advisory locks; without them, run a single writer per file.
    import fcntl
except ImportError:  # pragma: no cover - not POSIX
    fcntl = None  # type: ignore[assignment]

__all__ = [
    "FileWitness",
    "HttpWitness",
    "Witness",
    "WitnessConflict",
    "WitnessRejected",
    "WitnessUnavailable",
    "check_succession",
    "check_witnessed",
]


class WitnessRejected(CheckpointError):
    """The witness refused the checkpoint (bad signature, rollback, fork, …)."""


class WitnessConflict(WitnessRejected):
    """The checkpoint contradicts what the witness holds: a rollback, fork or time warp."""


class WitnessUnavailable(OSError):
    """The witness could not be reached or answered unexpectedly; try again later."""


class Witness(Protocol):
    """Somewhere outside the database that keeps signed checkpoints."""

    def submit(self, signed: SignedCheckpoint) -> bool:
        """Store ``signed``. True if it was new, False if it was already the latest.

        Raises :class:`WitnessRejected` if the witness refuses it.
        """
        ...


def check_succession(previous: SignedCheckpoint | None, new: SignedCheckpoint) -> bool:
    """Check that ``new`` may follow ``previous`` (the latest for the same log).

    Returns False if ``new`` repeats ``previous`` exactly (nothing to store), True if it
    is a valid successor, and raises :class:`WitnessRejected` otherwise.
    """
    if previous is None:
        return True
    old, cur = previous.checkpoint, new.checkpoint
    if cur.sequence < old.sequence:
        raise WitnessConflict(
            f"rollback: sequence {cur.sequence} is below the witnessed {old.sequence}"
        )
    if cur.sequence == old.sequence and cur.entry_hash != old.entry_hash:
        raise WitnessConflict(
            f"fork: sequence {cur.sequence} was witnessed with entry_hash {old.entry_hash}"
        )
    if cur.issued_at < old.issued_at:  # fixed-width UTC strings sort by time
        raise WitnessConflict(f"issued_at {cur.issued_at} is before the witnessed {old.issued_at}")
    # The same statement again (perhaps signed by another trusted key): nothing to keep.
    return cur != old


def _keys(public_keys: Ed25519PublicKey | Iterable[Ed25519PublicKey]) -> list[Ed25519PublicKey]:
    if isinstance(public_keys, Ed25519PublicKey):
        return [public_keys]
    keys = list(public_keys)
    if not keys:
        raise ValueError("a witness needs at least one trusted public key")
    return keys


class FileWitness:
    """An append-only JSON Lines file of signed checkpoints, possibly for several logs.

    Every submission is verified against ``public_keys`` (and ``log_id``, if given) and
    checked with :func:`check_succession` against the latest line for its log before it
    is appended and fsynced. On POSIX the file is locked while doing so, so several
    processes may share it. Lines are never changed or removed.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        public_keys: Ed25519PublicKey | Iterable[Ed25519PublicKey],
        *,
        log_id: str | None = None,
    ) -> None:
        self.path = Path(path)
        self.public_keys = _keys(public_keys)
        self.log_id = log_id

    def entries(self) -> list[SignedCheckpoint]:
        """Every stored checkpoint, oldest first (signatures are not re-checked)."""
        try:
            with self.path.open(encoding="utf-8") as stream:
                return list(_parse_lines(stream, self.path))
        except FileNotFoundError:
            return []

    def latest(self, log_id: str) -> SignedCheckpoint | None:
        """The most recent stored checkpoint for ``log_id``, if any."""
        found = [s for s in self.entries() if s.checkpoint.log_id == log_id]
        return found[-1] if found else None

    def submit(self, signed: SignedCheckpoint) -> bool:
        """Verify and append ``signed``; see :class:`Witness`."""
        try:
            verify_checkpoint(signed, self.public_keys, log_id=self.log_id)
        except CheckpointError as exc:
            raise WitnessRejected(str(exc)) from exc
        with self._locked() as stream:
            stream.seek(0)
            log_id = signed.checkpoint.log_id
            previous = None
            for stored in _parse_lines(stream, self.path):
                if stored.checkpoint.log_id == log_id:
                    previous = stored
            if not check_succession(previous, signed):
                return False
            stream.seek(0, os.SEEK_END)
            stream.write(json.dumps(signed.to_dict(), sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return True

    @contextmanager
    def _locked(self) -> Iterator[IO[str]]:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        with os.fdopen(fd, "r+", encoding="utf-8") as stream:
            if fcntl is not None:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            yield stream


def _parse_lines(stream: IO[str], path: Path) -> Iterator[SignedCheckpoint]:
    for number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            yield SignedCheckpoint.from_json(line)
        except CheckpointError as exc:
            raise CheckpointError(f"{path} line {number}: {exc}") from exc


class HttpWitness:
    """Submits checkpoints to a witness server with ``POST {url}``.

    The server answers ``201`` (stored), ``200`` (already the latest) or ``409``/``422``
    (refused, raised as :class:`WitnessRejected`). Anything else, and network errors,
    raise :class:`WitnessUnavailable`. ``token`` is sent as a bearer token.
    """

    def __init__(self, url: str, *, token: str | None = None, timeout: float = 10.0) -> None:
        scheme = urllib.parse.urlsplit(url).scheme
        if scheme not in ("http", "https"):
            raise ValueError(f"witness URL must be http or https, not {url!r}")
        self.url = url
        self.token = token
        self.timeout = timeout

    def submit(self, signed: SignedCheckpoint) -> bool:
        """Send ``signed`` to the server; see :class:`Witness`."""
        headers = {"content-type": "application/json", "accept": "application/json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        body = json.dumps(signed.to_dict()).encode("utf-8")
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310 - scheme checked in __init__
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                status = response.status
        except urllib.error.HTTPError as exc:
            detail = _problem_detail(exc)
            if exc.code in (409, 422):
                raise WitnessRejected(f"witness refused the checkpoint: {detail}") from exc
            raise WitnessUnavailable(f"witness answered {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise WitnessUnavailable(f"cannot reach witness {self.url}: {exc}") from exc
        if status == 201:
            return True
        if status == 200:
            return False
        raise WitnessUnavailable(f"witness answered unexpected status {status}")

    def entries(self, log_id: str | None = None) -> list[SignedCheckpoint]:
        """Every checkpoint the server holds (of ``log_id``, if given), oldest first.

        Signatures are not checked here; :func:`check_witnessed` does that.
        """
        url = self.url
        if log_id is not None:
            sep = "&" if urllib.parse.urlsplit(url).query else "?"
            url = f"{url}{sep}{urllib.parse.urlencode({'log_id': log_id})}"
        request = urllib.request.Request(url, headers={"accept": "application/json"})  # noqa: S310 - scheme checked in __init__
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                doc = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise WitnessUnavailable(
                f"witness answered {exc.code}: {_problem_detail(exc)}"
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise WitnessUnavailable(f"cannot reach witness {self.url}: {exc}") from exc
        except ValueError as exc:
            raise WitnessUnavailable(f"witness sent invalid JSON: {exc}") from exc
        items = doc.get("checkpoints") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            raise WitnessUnavailable("witness response has no 'checkpoints' list")
        return [SignedCheckpoint.from_dict(item) for item in items]


def _problem_detail(error: urllib.error.HTTPError) -> str:
    try:
        doc = json.loads(error.read(65536))
        return str(doc.get("detail") or doc.get("title") or error.reason)
    except (ValueError, AttributeError, OSError):
        return str(error.reason)


def check_witnessed(
    witnessed: Iterable[SignedCheckpoint],
    source: EntrySource,
    public_keys: Ed25519PublicKey | Iterable[Ed25519PublicKey],
    *,
    log_id: str,
) -> int:
    """Check every witnessed checkpoint of ``log_id`` against the log; return how many.

    Each must carry a valid signature and the log must still hold its entry hash (see
    :func:`~tamper_evident_audit.checkpoint.check_against_log`). Checkpoints of other
    logs are skipped. Raises :class:`CheckpointError` on the first failure.
    """
    keys = _keys(public_keys)
    count = 0
    for signed in witnessed:
        if signed.checkpoint.log_id != log_id:
            continue
        checkpoint = verify_checkpoint(signed, keys, log_id=log_id)
        check_against_log(checkpoint, source)
        count += 1
    return count
