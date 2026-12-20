"""Signed checkpoints of the chain head (Ed25519).

A *checkpoint* states "log ``log_id`` had entry hash ``entry_hash`` at ``sequence``, as
of ``issued_at``". Because every entry hash commits to all entries before it (see
:mod:`tamper_evident_audit.chain`), a signed checkpoint fixes the whole history up to
that sequence. Someone who can rewrite the database can recompute the chain, but not
forge a signature without the signing key, so keep that key away from the database.

The signature is Ed25519 (RFC 8032) over a domain tag and the RFC 8785 canonical JSON of
the checkpoint body::

    signature = Ed25519-Sign(key, CHECKPOINT_TAG || JCS(body))

``key_id`` is the hex SHA-256 of the 32-byte raw public key. It tells a verifier which
key to try; it is not itself trusted.

Command line: ``python -m tamper_evident_audit.checkpoint --help``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as exc:  # pragma: no cover - depends on the environment
    raise ImportError(
        "checkpoints need the 'cryptography' package; install 'tamper-evident-audit[checkpoint]'"
    ) from exc

from ..canonical import canonicalize
from ..chain import ChainLink, entry_hash, event_digest
from ..errors import ChainError
from ..verify import EntrySource, check_entry

__all__ = [
    "CHECKPOINT_FORMAT",
    "CHECKPOINT_TAG",
    "Checkpoint",
    "CheckpointError",
    "SignedCheckpoint",
    "check_against_log",
    "head_link",
    "key_id",
    "sign_checkpoint",
    "verify_checkpoint",
]

#: Value of the ``format`` field of a checkpoint body.
CHECKPOINT_FORMAT = "tamper-evident-audit/checkpoint/v1"
#: Domain-separation prefix of the signed message.
CHECKPOINT_TAG = b"tamper-evident-audit:checkpoint:v1\n"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_LOG_ID = re.compile(r"[\x21-\x7e]{1,200}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_BODY_KEYS = {"format", "log_id", "sequence", "entry_hash", "issued_at"}


class CheckpointError(ValueError):
    """Raised when a checkpoint is malformed, its signature fails, or the log disagrees."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckpointError(message)


@dataclass(frozen=True, slots=True)
class Checkpoint:
    """The signed statement: the log's entry hash at a sequence number, and when."""

    log_id: str
    sequence: int
    entry_hash: str
    issued_at: str

    def __post_init__(self) -> None:
        _require(
            isinstance(self.log_id, str) and bool(_LOG_ID.fullmatch(self.log_id)),
            "log_id must be 1-200 printable ASCII characters without spaces",
        )
        _require(
            isinstance(self.sequence, int)
            and not isinstance(self.sequence, bool)
            and 1 <= self.sequence <= 2**53 - 1,
            "sequence must be a positive integer",
        )
        _require(
            isinstance(self.entry_hash, str) and bool(_HEX64.fullmatch(self.entry_hash)),
            "entry_hash must be 64 lowercase hex characters",
        )
        _require(
            isinstance(self.issued_at, str) and bool(_TIME.fullmatch(self.issued_at)),
            "issued_at must look like 2024-01-31T12:00:00Z",
        )
        try:
            datetime.strptime(self.issued_at, _TIME_FORMAT)
        except ValueError as exc:
            raise CheckpointError(f"issued_at is not a valid time: {exc}") from exc

    @classmethod
    def for_link(
        cls, link: ChainLink, log_id: str, issued_at: datetime | None = None
    ) -> Checkpoint:
        """A checkpoint of ``link`` (normally the chain head), issued now by default."""
        when = (issued_at or datetime.now(UTC)).astimezone(UTC)
        return cls(log_id, link.sequence, link.entry_hash, when.strftime(_TIME_FORMAT))

    def to_dict(self) -> dict[str, Any]:
        """The body as a JSON-safe ``dict`` (including ``format``)."""
        return {
            "format": CHECKPOINT_FORMAT,
            "log_id": self.log_id,
            "sequence": self.sequence,
            "entry_hash": self.entry_hash,
            "issued_at": self.issued_at,
        }

    @classmethod
    def from_dict(cls, doc: Any) -> Checkpoint:
        """Parse a body produced by :meth:`to_dict`; unknown fields are rejected."""
        _require(isinstance(doc, Mapping), "checkpoint must be an object")
        _require(set(doc) == _BODY_KEYS, f"checkpoint fields must be {sorted(_BODY_KEYS)}")
        _require(doc["format"] == CHECKPOINT_FORMAT, f"format must be {CHECKPOINT_FORMAT!r}")
        return cls(doc["log_id"], doc["sequence"], doc["entry_hash"], doc["issued_at"])

    def message(self) -> bytes:
        """The exact bytes that are signed."""
        return CHECKPOINT_TAG + canonicalize(self.to_dict())


def key_id(public_key: Ed25519PublicKey) -> str:
    """Hex SHA-256 of the raw 32-byte public key."""
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class SignedCheckpoint:
    """A checkpoint with its Ed25519 signature and the signing key's id."""

    checkpoint: Checkpoint
    key_id: str
    signature: bytes

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form; the signature is standard base64 (RFC 4648, padded)."""
        return {
            "checkpoint": self.checkpoint.to_dict(),
            "key_id": self.key_id,
            "signature": base64.b64encode(self.signature).decode("ascii"),
        }

    def to_json(self) -> str:
        """The signed checkpoint as an indented JSON document (with a final newline)."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_dict(cls, doc: Any) -> SignedCheckpoint:
        """Parse :meth:`to_dict` output. Does **not** check the signature."""
        _require(isinstance(doc, Mapping), "signed checkpoint must be an object")
        _require(
            set(doc) == {"checkpoint", "key_id", "signature"},
            "signed checkpoint fields must be checkpoint, key_id and signature",
        )
        kid, sig = doc["key_id"], doc["signature"]
        _require(
            isinstance(kid, str) and bool(_HEX64.fullmatch(kid)),
            "key_id must be 64 lowercase hex characters",
        )
        _require(isinstance(sig, str), "signature must be a base64 string")
        try:
            signature = base64.b64decode(sig, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CheckpointError(f"signature is not valid base64: {exc}") from exc
        _require(len(signature) == 64, "signature must be 64 bytes")
        return cls(Checkpoint.from_dict(doc["checkpoint"]), kid, signature)

    @classmethod
    def from_json(cls, text: str) -> SignedCheckpoint:
        """Parse a signed checkpoint document. Does **not** check the signature."""
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise CheckpointError(f"not valid JSON: {exc}") from exc
        return cls.from_dict(doc)


def sign_checkpoint(checkpoint: Checkpoint, private_key: Ed25519PrivateKey) -> SignedCheckpoint:
    """Sign ``checkpoint`` with ``private_key``."""
    signature = private_key.sign(checkpoint.message())
    return SignedCheckpoint(checkpoint, key_id(private_key.public_key()), signature)


def verify_checkpoint(
    signed: SignedCheckpoint,
    public_keys: Ed25519PublicKey | Iterable[Ed25519PublicKey],
    *,
    log_id: str | None = None,
) -> Checkpoint:
    """Check the signature against the trusted ``public_keys``; return the checkpoint.

    The key whose id equals ``signed.key_id`` is used, so a set of keys (e.g. old and
    new during a rotation) can be passed. With ``log_id``, the checkpoint must also be
    for that log. Raises :class:`CheckpointError` otherwise.
    """
    keys = [public_keys] if isinstance(public_keys, Ed25519PublicKey) else list(public_keys)
    key = next((k for k in keys if key_id(k) == signed.key_id), None)
    if key is None:
        raise CheckpointError(f"no trusted public key has key_id {signed.key_id}")
    try:
        key.verify(signed.signature, signed.checkpoint.message())
    except InvalidSignature as exc:
        raise CheckpointError("signature does not verify") from exc
    if log_id is not None:
        _require(
            signed.checkpoint.log_id == log_id,
            f"checkpoint is for log {signed.checkpoint.log_id!r}, not {log_id!r}",
        )
    return signed.checkpoint


def head_link(source: EntrySource, sequence: int | None = None) -> ChainLink:
    """Read the link at ``sequence`` (default: the head) and check it against its event.

    The entry's event must be valid and its event digest and entry hash must recompute,
    so a checkpoint is never issued for a link that does not match its own event. This
    does not verify the chain before it; run the chain verifier for that.
    """
    head = source.head_sequence()
    _require(head > 0, "the log is empty; there is nothing to checkpoint")
    seq = head if sequence is None else sequence
    _require(1 <= seq <= head, f"sequence {seq} is not in the log (head is {head})")
    entry = source.entry_at(seq)
    if entry is None:
        raise CheckpointError(f"the log has no entry at sequence {seq}")
    link = entry.link
    try:
        event = check_entry(entry)
    except ChainError as exc:
        raise CheckpointError(str(exc)) from exc
    _require(link.event_digest == event_digest(event), f"link {seq}: event_digest mismatch")
    _require(
        link.entry_hash == entry_hash(seq, link.prev_hash, link.event_digest),
        f"link {seq}: entry_hash does not match the link",
    )
    return link


def check_against_log(checkpoint: Checkpoint, source: EntrySource) -> ChainLink:
    """Check that the log still holds the checkpointed entry hash; return that link.

    Raises :class:`CheckpointError` if the entry is gone, its entry hash differs from
    the checkpoint, or it no longer matches its event. Combined with the chain verifier
    (which checks every link up to the head), this shows the history the checkpoint
    covers has not been rewritten.
    """
    link = head_link(source, checkpoint.sequence)
    _require(
        link.entry_hash == checkpoint.entry_hash,
        f"link {checkpoint.sequence}: entry_hash differs from the checkpoint",
    )
    return link
