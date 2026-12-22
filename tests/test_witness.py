"""Tests for checkpoint witnesses: succession rules, file store, HTTP server and client, CLI."""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("starlette")

import uvicorn  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402
from test_checkpoint import ListSource, build, export  # noqa: E402

from tamper_evident_audit.checkpoint import (  # noqa: E402
    Checkpoint,
    CheckpointError,
    SignedCheckpoint,
    sign_checkpoint,
)
from tamper_evident_audit.checkpoint.__main__ import WITNESS_TOKEN_ENV, main  # noqa: E402
from tamper_evident_audit.checkpoint.keys import write_public_key  # noqa: E402
from tamper_evident_audit.checkpoint.witness import (  # noqa: E402
    FileWitness,
    HttpWitness,
    WitnessConflict,
    WitnessRejected,
    WitnessUnavailable,
    check_succession,
    check_witnessed,
)
from tamper_evident_audit.checkpoint.witness_server import (  # noqa: E402
    MAX_BODY_BYTES,
    create_witness_app,
)

T0 = datetime(2024, 2, 1, tzinfo=UTC)
ENTRIES = build(5)


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def signed_at(
    key: Ed25519PrivateKey, seq: int, minutes: int = 0, log_id: str = "audit-test"
) -> SignedCheckpoint:
    link = ENTRIES[seq - 1].link
    return sign_checkpoint(Checkpoint.for_link(link, log_id, T0 + timedelta(minutes=minutes)), key)


def forged(key: Ed25519PrivateKey, seq: int, minutes: int = 0) -> SignedCheckpoint:
    """A checkpoint signed by the right key but with a different entry hash."""
    cp = Checkpoint(
        "audit-test",
        seq,
        "cd" * 32,
        (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return sign_checkpoint(cp, key)


# --- succession -----------------------------------------------------------------------


def test_succession_rules(key: Ed25519PrivateKey) -> None:
    first = signed_at(key, 2, 0)
    assert check_succession(None, first) is True
    assert check_succession(first, signed_at(key, 3, 1)) is True
    assert check_succession(first, signed_at(key, 2, 5)) is True  # same head, re-issued later
    assert check_succession(first, first) is False
    other_key = Ed25519PrivateKey.generate()
    assert check_succession(first, sign_checkpoint(first.checkpoint, other_key)) is False
    with pytest.raises(WitnessConflict, match="rollback"):
        check_succession(first, signed_at(key, 1, 1))
    with pytest.raises(WitnessConflict, match="fork"):
        check_succession(first, forged(key, 2, 1))
    with pytest.raises(WitnessConflict, match="issued_at"):
        check_succession(signed_at(key, 2, 10), signed_at(key, 3, 1))


# --- file witness ---------------------------------------------------------------------


def test_file_witness_appends_and_refuses(tmp_path: Path, key: Ed25519PrivateKey) -> None:
    path = tmp_path / "witness.jsonl"
    witness = FileWitness(path, key.public_key())
    assert witness.entries() == []
    assert witness.latest("audit-test") is None

    assert witness.submit(signed_at(key, 2, 0)) is True
    assert witness.submit(signed_at(key, 2, 0)) is False
    assert witness.submit(signed_at(key, 4, 1)) is True
    assert witness.submit(signed_at(key, 1, 2, log_id="other-log")) is True  # logs are separate

    with pytest.raises(WitnessConflict, match="rollback"):
        witness.submit(signed_at(key, 3, 3))
    with pytest.raises(WitnessConflict, match="fork"):
        witness.submit(forged(key, 4, 3))
    with pytest.raises(WitnessRejected, match="no trusted public key"):
        witness.submit(signed_at(Ed25519PrivateKey.generate(), 5, 3))

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert [s.checkpoint.sequence for s in witness.entries()] == [2, 4, 1]
    latest = witness.latest("audit-test")
    assert latest is not None and latest.checkpoint.sequence == 4


def test_file_witness_log_id_and_corruption(tmp_path: Path, key: Ed25519PrivateKey) -> None:
    path = tmp_path / "witness.jsonl"
    witness = FileWitness(path, [key.public_key()], log_id="audit-test")
    with pytest.raises(WitnessRejected, match="not 'audit-test'"):
        witness.submit(signed_at(key, 1, log_id="other-log"))
    with pytest.raises(ValueError, match="at least one"):
        FileWitness(path, [])
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(CheckpointError, match="line 1"):
        witness.entries()


def test_check_witnessed(key: Ed25519PrivateKey) -> None:
    witnessed = [signed_at(key, 2, 0), signed_at(key, 5, 1), signed_at(key, 1, 0, "x-log")]
    assert (
        check_witnessed(witnessed, ListSource(ENTRIES), key.public_key(), log_id="audit-test") == 2
    )

    truncated = ListSource(ENTRIES[:4])
    with pytest.raises(CheckpointError, match="not in the log"):
        check_witnessed(witnessed, truncated, key.public_key(), log_id="audit-test")

    # A witnessed hash the log no longer has: the history it covered was rewritten.
    with pytest.raises(CheckpointError, match="differs from the checkpoint"):
        check_witnessed(
            [forged(key, 2)], ListSource(ENTRIES), key.public_key(), log_id="audit-test"
        )
    with pytest.raises(CheckpointError, match="no trusted public key"):
        check_witnessed(
            witnessed,
            ListSource(ENTRIES),
            Ed25519PrivateKey.generate().public_key(),
            log_id="audit-test",
        )


# --- HTTP server ----------------------------------------------------------------------


@pytest.fixture
def server_witness(tmp_path: Path, key: Ed25519PrivateKey) -> FileWitness:
    return FileWitness(tmp_path / "server.jsonl", key.public_key())


def test_server_submit_and_read(server_witness: FileWitness, key: Ed25519PrivateKey) -> None:
    client = TestClient(create_witness_app(server_witness))
    first = signed_at(key, 2).to_dict()
    response = client.post("/v1/checkpoints", json=first)
    assert response.status_code == 201
    assert response.json()["stored"] is True
    assert response.headers["cache-control"] == "no-store"
    assert client.post("/v1/checkpoints", json=first).status_code == 200

    rollback = client.post("/v1/checkpoints", json=signed_at(key, 1, 1).to_dict())
    assert rollback.status_code == 409
    assert rollback.headers["content-type"] == "application/problem+json"
    assert "rollback" in rollback.json()["detail"]

    stranger = signed_at(Ed25519PrivateKey.generate(), 3, 1).to_dict()
    assert client.post("/v1/checkpoints", json=stranger).status_code == 422
    assert client.post("/v1/checkpoints", json={"checkpoint": {}}).status_code == 422
    assert client.post("/v1/checkpoints", content=b"{nope").status_code == 400
    big = b"[" + b"0," * MAX_BODY_BYTES + b"0]"
    assert client.post("/v1/checkpoints", content=big).status_code == 413

    assert client.get("/v1/checkpoints").json() == {"checkpoints": [first]}
    assert client.get("/v1/checkpoints", params={"log_id": "nope"}).json() == {"checkpoints": []}
    assert client.get("/v1/checkpoints/latest", params={"log_id": "audit-test"}).json() == first
    assert client.get("/v1/checkpoints/latest", params={"log_id": "nope"}).status_code == 404
    assert client.get("/v1/checkpoints/latest").status_code == 400


def test_server_token(server_witness: FileWitness, key: Ed25519PrivateKey) -> None:
    client = TestClient(create_witness_app(server_witness, token="s3cret"))
    body = signed_at(key, 2).to_dict()
    missing = client.post("/v1/checkpoints", json=body)
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"
    wrong = {"authorization": "Bearer nope"}
    assert client.post("/v1/checkpoints", json=body, headers=wrong).status_code == 401
    good = {"authorization": "Bearer s3cret"}
    assert client.post("/v1/checkpoints", json=body, headers=good).status_code == 201
    assert client.get("/v1/checkpoints").status_code == 200  # reading stays public


# --- HTTP client against a real server --------------------------------------------------


@pytest.fixture
def live_url(server_witness: FileWitness) -> Iterator[str]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        create_witness_app(server_witness, token="s3cret"), log_level="warning", lifespan="off"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started
    yield f"http://127.0.0.1:{port}/v1/checkpoints"
    server.should_exit = True
    thread.join(timeout=10)
    sock.close()


def test_http_witness_round_trip(live_url: str, key: Ed25519PrivateKey) -> None:
    witness = HttpWitness(live_url, token="s3cret")
    assert witness.submit(signed_at(key, 2)) is True
    assert witness.submit(signed_at(key, 2)) is False
    assert witness.submit(signed_at(key, 4, 1)) is True
    with pytest.raises(WitnessRejected, match="fork"):
        witness.submit(forged(key, 4, 2))
    with pytest.raises(WitnessRejected, match="no trusted public key"):
        witness.submit(signed_at(Ed25519PrivateKey.generate(), 5, 2))
    with pytest.raises(WitnessUnavailable, match="401"):
        HttpWitness(live_url, token="wrong").submit(signed_at(key, 5, 2))

    entries = witness.entries("audit-test")
    assert [s.checkpoint.sequence for s in entries] == [2, 4]
    assert witness.entries("nope") == []
    assert check_witnessed(entries, ListSource(ENTRIES), key.public_key(), log_id="audit-test") == 2


def test_http_witness_unreachable_and_bad_url() -> None:
    with pytest.raises(ValueError, match="http or https"):
        HttpWitness("file:///etc/passwd")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here now
    witness = HttpWitness(f"http://127.0.0.1:{port}/v1/checkpoints", timeout=2)
    with pytest.raises(WitnessUnavailable, match="cannot reach"):
        witness.entries()


# --- CLI ------------------------------------------------------------------------------


def test_cli_publish_and_check(
    tmp_path: Path, key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    pub = tmp_path / "pub.pem"
    write_public_key(pub, key.public_key())
    log = export(tmp_path / "log.jsonl", ENTRIES)
    store = tmp_path / "witness.jsonl"
    keys = ["--public-key", str(pub)]

    cp = tmp_path / "cp.json"
    cp.write_text(signed_at(key, 3).to_json(), encoding="utf-8")
    assert main(["publish", str(cp), "--witness", str(store), *keys]) == 0
    assert "stored" in capsys.readouterr().out
    assert main(["publish", str(cp), "--witness", str(store), *keys]) == 0
    assert "already witnessed" in capsys.readouterr().out

    older = tmp_path / "older.json"
    older.write_text(signed_at(key, 1, 1).to_json(), encoding="utf-8")
    assert main(["publish", str(older), "--witness", str(store), *keys]) == 1
    assert "rollback" in capsys.readouterr().out
    assert main(["publish", str(cp), "--witness", str(store), *keys, "--log-id", "x"]) == 1
    capsys.readouterr()

    check = ["check-witness", str(store), *keys, "--log-id", "audit-test"]
    assert main([*check, "--file", str(log)]) == 0
    assert "all 1 witnessed" in capsys.readouterr().out
    short = export(tmp_path / "short.jsonl", ENTRIES[:2])
    assert main([*check, "--file", str(short)]) == 1
    assert "not in the log" in capsys.readouterr().out
    assert main(["check-witness", str(store), *keys, "--log-id", "nope", "--file", str(log)]) == 1
    assert "no checkpoint" in capsys.readouterr().out


def test_cli_publish_over_http(
    tmp_path: Path,
    key: Ed25519PrivateKey,
    live_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pub = tmp_path / "pub.pem"
    write_public_key(pub, key.public_key())
    cp = tmp_path / "cp.json"
    cp.write_text(signed_at(key, 5).to_json(), encoding="utf-8")
    args = ["publish", str(cp), "--witness", live_url, "--public-key", str(pub)]

    assert main(args) == 2  # no token: the server answers 401
    assert "401" in capsys.readouterr().err
    monkeypatch.setenv(WITNESS_TOKEN_ENV, "s3cret")
    assert main(args) == 0
    assert "stored" in capsys.readouterr().out

    log = export(tmp_path / "log.jsonl", ENTRIES)
    check = ["check-witness", live_url, "--public-key", str(pub), "--log-id", "audit-test"]
    assert main([*check, "--file", str(log)]) == 0
    assert json.loads(cp.read_text())["checkpoint"]["sequence"] == 5


def test_cli_check_witness_needs_a_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit):
        main(["check-witness", "w.jsonl", "--public-key", "k.pem", "--log-id", "x"])
