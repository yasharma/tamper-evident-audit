"""Tests for signed checkpoints: format, signing, key files, log checks and CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from tamper_evident_audit import AuditEvent, ChainLink, HashChain, canonicalize  # noqa: E402
from tamper_evident_audit.checkpoint import (  # noqa: E402
    CHECKPOINT_FORMAT,
    Checkpoint,
    CheckpointError,
    SignedCheckpoint,
    check_against_log,
    head_link,
    key_id,
    sign_checkpoint,
    verify_checkpoint,
)
from tamper_evident_audit.checkpoint.__main__ import PASSPHRASE_ENV, main  # noqa: E402
from tamper_evident_audit.checkpoint.keys import (  # noqa: E402
    load_private_key,
    load_public_key,
    write_private_key,
    write_public_key,
)
from tamper_evident_audit.verify import StoredEntry  # noqa: E402

VECTORS = Path(__file__).parent.parent / "test-vectors"
HEX = "ab" * 32


def make_event(n: int) -> AuditEvent:
    return AuditEvent.from_dict(
        {
            "event_id": str(uuid.UUID(int=n)),
            "occurred_at": "2024-01-31T12:00:00Z",
            "actor": {"type": "user", "id": f"u-{n}"},
            "action": "document.read",
            "resource": {"type": "document", "id": f"doc-{n}"},
            "outcome": "success",
            "context": {"source": "files-api"},
        }
    )


def build(count: int) -> list[StoredEntry]:
    chain = HashChain()
    out = []
    for n in range(1, count + 1):
        event = make_event(n)
        out.append(StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode()))
    return out


class ListSource:
    def __init__(self, entries: list[StoredEntry]) -> None:
        self.rows = list(entries)

    def head_sequence(self) -> int:
        return max((e.link.sequence for e in self.rows), default=0)

    def entry_at(self, sequence: int) -> StoredEntry | None:
        return next((e for e in self.rows if e.link.sequence == sequence), None)

    def entries(self, after: int, upto: int) -> Iterator[StoredEntry]:
        yield from (e for e in self.rows if after < e.link.sequence <= upto)


def export(path: Path, entries: list[StoredEntry]) -> Path:
    lines = [json.dumps({**e.link.to_dict(), "event": json.loads(str(e.event))}) for e in entries]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


# --- test vector ----------------------------------------------------------------------


def test_vector_recomputes_independently() -> None:
    """Rebuild the vector with plain json/hashlib and raw Ed25519, not the library."""
    vec = json.loads((VECTORS / "checkpoint-v1.json").read_text())
    chain = json.loads((VECTORS / "hash-chain-v1.json").read_text())
    body = vec["signed_checkpoint"]["checkpoint"]
    assert body["entry_hash"] == chain["entries"][-1]["link"]["entry_hash"]
    assert body["sequence"] == chain["entries"][-1]["link"]["sequence"]

    # ASCII strings and small integers only, so sorted compact JSON equals RFC 8785.
    message = (
        vec["checkpoint_tag"].encode()
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    )
    assert message.decode() == vec["message"]

    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vec["private_key"]))
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(vec["public_key"]))
    # RFC 8032 section 7.1, test 1.
    assert vec["public_key"] == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert vec["key_id"] == hashlib.sha256(bytes.fromhex(vec["public_key"])).hexdigest()
    signature = base64.b64decode(vec["signed_checkpoint"]["signature"])
    assert private.sign(message) == signature  # Ed25519 is deterministic
    public.verify(signature, message)


def test_vector_matches_library() -> None:
    vec = json.loads((VECTORS / "checkpoint-v1.json").read_text())
    signed = SignedCheckpoint.from_dict(vec["signed_checkpoint"])
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(vec["public_key"]))
    assert verify_checkpoint(signed, public, log_id="example-audit-log") == signed.checkpoint
    assert signed.checkpoint.message().decode() == vec["message"]
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vec["private_key"]))
    assert sign_checkpoint(signed.checkpoint, private) == signed


# --- format ---------------------------------------------------------------------------


def test_for_link_uses_utc_seconds() -> None:
    link = ChainLink.create(5, "0" * 64, HEX)
    when = datetime(2024, 1, 31, 16, 0, 0, 999999, tzinfo=timezone(timedelta(hours=4)))
    cp = Checkpoint.for_link(link, "audit-prod", when)
    assert cp.issued_at == "2024-01-31T12:00:00Z"
    assert cp.to_dict() == {
        "format": CHECKPOINT_FORMAT,
        "log_id": "audit-prod",
        "sequence": 5,
        "entry_hash": link.entry_hash,
        "issued_at": "2024-01-31T12:00:00Z",
    }
    assert Checkpoint.from_dict(cp.to_dict()) == cp


@pytest.mark.parametrize(
    "changes",
    [
        {"log_id": ""},
        {"log_id": "has space"},
        {"log_id": "x" * 201},
        {"sequence": 0},
        {"sequence": True},
        {"sequence": "1"},
        {"entry_hash": HEX.upper()},
        {"entry_hash": "ab"},
        {"issued_at": "2024-01-31T12:00:00+00:00"},
        {"issued_at": "2024-02-30T12:00:00Z"},
    ],
)
def test_checkpoint_rejects_bad_fields(changes: dict[str, Any]) -> None:
    fields = {"log_id": "l", "sequence": 1, "entry_hash": HEX, "issued_at": "2024-01-31T12:00:00Z"}
    with pytest.raises(CheckpointError):
        Checkpoint(**{**fields, **changes})


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["checkpoint"].update(extra=1),
        lambda d: d["checkpoint"].update(format="other/v1"),
        lambda d: d.update(signature="not base64!"),
        lambda d: d.update(signature=base64.b64encode(b"short").decode()),
        lambda d: d.update(key_id="nothex"),
        lambda d: d.pop("key_id"),
    ],
)
def test_signed_checkpoint_rejects_malformed(key: Ed25519PrivateKey, mutate: Any) -> None:
    cp = Checkpoint.for_link(ChainLink.create(1, "0" * 64, HEX), "l")
    doc = sign_checkpoint(cp, key).to_dict()
    mutate(doc)
    with pytest.raises(CheckpointError):
        SignedCheckpoint.from_dict(doc)


def test_from_json_rejects_non_json() -> None:
    with pytest.raises(CheckpointError, match="not valid JSON"):
        SignedCheckpoint.from_json("{")


# --- signing --------------------------------------------------------------------------


def test_sign_and_verify_round_trip(key: Ed25519PrivateKey) -> None:
    cp = Checkpoint.for_link(ChainLink.create(1, "0" * 64, HEX), "audit-prod")
    signed = SignedCheckpoint.from_json(sign_checkpoint(cp, key).to_json())
    assert signed.key_id == key_id(key.public_key())
    other = Ed25519PrivateKey.generate().public_key()
    assert verify_checkpoint(signed, [other, key.public_key()]) == cp


def test_verify_rejects_tampering_and_unknown_keys(key: Ed25519PrivateKey) -> None:
    cp = Checkpoint.for_link(ChainLink.create(1, "0" * 64, HEX), "audit-prod")
    signed = sign_checkpoint(cp, key)
    for forged in (
        replace(signed, checkpoint=replace(cp, sequence=2)),
        replace(signed, checkpoint=replace(cp, log_id="audit-test")),
        replace(signed, signature=bytes(64)),
    ):
        with pytest.raises(CheckpointError, match="signature does not verify"):
            verify_checkpoint(forged, key.public_key())
    with pytest.raises(CheckpointError, match="no trusted public key"):
        verify_checkpoint(signed, Ed25519PrivateKey.generate().public_key())
    with pytest.raises(CheckpointError, match="not 'audit-test'"):
        verify_checkpoint(signed, key.public_key(), log_id="audit-test")


# --- keys -----------------------------------------------------------------------------


def test_key_files_round_trip(tmp_path: Path, key: Ed25519PrivateKey) -> None:
    write_private_key(tmp_path / "k", key, b"secret")
    write_public_key(tmp_path / "k.pub", key.public_key())
    assert stat.S_IMODE(os.stat(tmp_path / "k").st_mode) == 0o600
    loaded = load_private_key(tmp_path / "k", b"secret")
    assert key_id(loaded.public_key()) == key_id(load_public_key(tmp_path / "k.pub"))
    with pytest.raises(CheckpointError):
        load_private_key(tmp_path / "k")  # passphrase needed
    with pytest.raises(CheckpointError):
        load_public_key(tmp_path / "k")
    with pytest.raises(CheckpointError, match="cannot read"):
        load_public_key(tmp_path / "missing.pub")
    with pytest.raises(FileExistsError):
        write_private_key(tmp_path / "k", key)


# --- against the log ------------------------------------------------------------------


def test_head_link_and_check_against_log() -> None:
    entries = build(4)
    source = ListSource(entries)
    assert head_link(source) == entries[-1].link
    assert head_link(source, 2) == entries[1].link
    cp = Checkpoint.for_link(entries[2].link, "l")
    assert check_against_log(cp, source) == entries[2].link


def test_head_link_refuses_bad_logs() -> None:
    with pytest.raises(CheckpointError, match="empty"):
        head_link(ListSource([]))
    entries = build(3)
    with pytest.raises(CheckpointError, match="not in the log"):
        head_link(ListSource(entries), 4)
    with pytest.raises(CheckpointError, match="no entry"):
        head_link(ListSource(entries[:1] + entries[2:]), 2)
    edited = replace(entries[2], event=canonicalize(make_event(9).to_dict()).decode())
    with pytest.raises(CheckpointError, match="event_digest"):
        head_link(ListSource([*entries[:2], edited]))
    bad_link = replace(entries[2], link=replace(entries[2].link, prev_hash=HEX))
    with pytest.raises(CheckpointError, match="entry_hash"):
        head_link(ListSource([*entries[:2], bad_link]))


def test_check_against_log_detects_rewrite_and_truncation() -> None:
    entries = build(3)
    cp = Checkpoint.for_link(entries[1].link, "l")
    # A rewritten history with a different event 2 and recomputed links.
    chain = HashChain()
    rewritten = []
    for n in (1, 7, 3):
        event = make_event(n)
        rewritten.append(StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode()))
    with pytest.raises(CheckpointError, match="differs from the checkpoint"):
        check_against_log(cp, ListSource(rewritten))
    with pytest.raises(CheckpointError, match="not in the log"):
        check_against_log(cp, ListSource(entries[:1]))


# --- CLI ------------------------------------------------------------------------------


def test_cli_keygen_create_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    priv, pub = tmp_path / "signing.pem", tmp_path / "signing.pub.pem"
    assert main(["keygen", "--private-key", str(priv), "--public-key", str(pub)]) == 0
    kid = capsys.readouterr().out.split()[1]
    assert kid == key_id(load_public_key(pub))
    assert main(["keygen", "--private-key", str(priv), "--public-key", str(pub)]) == 2

    log = export(tmp_path / "log.jsonl", build(3))
    out = tmp_path / "cp.json"
    args = ["create", "--key", str(priv), "--log-id", "audit-prod", "--file", str(log)]
    assert main([*args, "--output", str(out)]) == 0
    assert "sequence 3" in capsys.readouterr().err
    signed = SignedCheckpoint.from_json(out.read_text())
    assert signed.key_id == kid and signed.checkpoint.sequence == 3

    assert main([*args, "--sequence", "2"]) == 0
    assert SignedCheckpoint.from_json(capsys.readouterr().out).checkpoint.sequence == 2

    verify = ["verify", str(out), "--public-key", str(pub)]
    assert main(verify) == 0
    assert "signature valid" in capsys.readouterr().out
    assert main([*verify, "--log-id", "audit-prod", "--file", str(log)]) == 0
    assert "the log matches it" in capsys.readouterr().out
    assert main([*verify, "--log-id", "audit-test"]) == 1

    # The log is truncated and rebuilt from a different history.
    chain = HashChain()
    other = []
    for n in (1, 2, 9):
        event = make_event(n)
        other.append(StoredEntry(chain.append(event), canonicalize(event.to_dict()).decode()))
    export(log, other)
    assert main([*verify, "--file", str(log)]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_cli_encrypted_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(PASSPHRASE_ENV, "correct horse")
    priv, pub = tmp_path / "k.pem", tmp_path / "k.pub"
    assert main(["keygen", "--private-key", str(priv), "--public-key", str(pub)]) == 0
    assert b"ENCRYPTED" in priv.read_bytes()
    log = export(tmp_path / "log.jsonl", build(1))
    create = ["create", "--key", str(priv), "--log-id", "l", "--file", str(log)]
    assert main(create) == 0
    monkeypatch.delenv(PASSPHRASE_ENV)
    capsys.readouterr()
    assert main(create) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_errors(
    tmp_path: Path, key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    priv = tmp_path / "k.pem"
    write_private_key(priv, key)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    create = ["create", "--key", str(priv), "--log-id", "l"]
    assert main([*create, "--file", str(empty)]) == 1
    assert "empty" in capsys.readouterr().err
    assert main([*create, "--file", str(tmp_path / "missing.jsonl")]) == 2
    assert main(["create", "--key", str(tmp_path / "nokey"), "--log-id", "l", "--file", "-"]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    write_public_key(tmp_path / "k.pub", key.public_key())
    assert main(["verify", str(bad), "--public-key", str(tmp_path / "k.pub")]) == 1
    assert main(["verify", str(tmp_path / "nope"), "--public-key", str(tmp_path / "k.pub")]) == 2


def test_cli_create_needs_a_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit) as exc:
        main(["create", "--key", str(tmp_path / "k"), "--log-id", "l"])
    assert exc.value.code == 2


def test_issued_now_is_recent(key: Ed25519PrivateKey) -> None:
    cp = Checkpoint.for_link(ChainLink.create(1, "0" * 64, HEX), "l")
    issued = datetime.strptime(cp.issued_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert abs(datetime.now(UTC) - issued) < timedelta(minutes=1)
