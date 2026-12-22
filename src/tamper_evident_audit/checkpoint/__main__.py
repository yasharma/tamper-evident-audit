"""Command line: ``python -m tamper_evident_audit.checkpoint COMMAND``.

Commands: ``keygen``, ``create``, ``verify``, ``publish`` (to a witness),
``check-witness`` (every witnessed checkpoint against the log) and ``serve-witness``.

Exit status: 0 on success, 1 if a checkpoint cannot be issued, does not verify, or is
refused by a witness, 2 for usage errors, unreadable files, database errors and
unreachable witnesses.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from ..verify.sources import SourceError, open_source
from . import (
    Checkpoint,
    CheckpointError,
    SignedCheckpoint,
    check_against_log,
    head_link,
    key_id,
    sign_checkpoint,
    verify_checkpoint,
)
from .keys import (
    generate_private_key,
    load_private_key,
    load_public_key,
    write_private_key,
    write_public_key,
)
from .witness import FileWitness, HttpWitness, Witness, check_witnessed

__all__ = ["PASSPHRASE_ENV", "WITNESS_TOKEN_ENV", "main"]

#: Environment variable holding the private key's passphrase, if it is encrypted.
PASSPHRASE_ENV = "AUDIT_CHECKPOINT_PASSPHRASE"  # noqa: S105 - a variable name, not a secret
#: Environment variable holding the bearer token for submitting to a witness server.
WITNESS_TOKEN_ENV = "AUDIT_WITNESS_TOKEN"  # noqa: S105 - a variable name, not a secret


class _UsageError(Exception):
    """A problem with the input files or environment (exit status 2)."""


def _add_log_options(parser: argparse.ArgumentParser) -> None:
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--database-url", help="libpq connection string or URL")
    where.add_argument(
        "--file", metavar="PATH", help="JSON Lines export of the read API ('-' for stdin)"
    )


def _add_public_keys(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--public-key",
        type=Path,
        action="append",
        required=True,
        metavar="PATH",
        help="trusted public key (repeat for several)",
    )


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.checkpoint",
        description="Create and verify Ed25519-signed checkpoints of the audit log head.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="generate a new signing key pair")
    keygen.add_argument("--private-key", type=Path, required=True, metavar="PATH")
    keygen.add_argument("--public-key", type=Path, required=True, metavar="PATH")

    create = commands.add_parser("create", help="sign a checkpoint of the log head")
    create.add_argument("--key", type=Path, required=True, metavar="PATH", help="private key")
    create.add_argument("--log-id", required=True, help="name of this log, e.g. audit-prod")
    create.add_argument(
        "--sequence", type=int, help="checkpoint this sequence instead of the current head"
    )
    create.add_argument(
        "--output", type=Path, metavar="PATH", help="write here (atomically) instead of stdout"
    )
    _add_log_options(create)

    verify = commands.add_parser("verify", help="check a signed checkpoint")
    verify.add_argument("checkpoint", help="signed checkpoint file ('-' for stdin)")
    _add_public_keys(verify)
    verify.add_argument("--log-id", help="require the checkpoint to be for this log")
    _add_log_options(verify)

    publish = commands.add_parser("publish", help="send a signed checkpoint to a witness")
    publish.add_argument("checkpoint", help="signed checkpoint file ('-' for stdin)")
    publish.add_argument(
        "--witness", required=True, help="witness file PATH or http(s) URL of a witness server"
    )
    _add_public_keys(publish)
    publish.add_argument("--log-id", help="require the checkpoint to be for this log")

    check = commands.add_parser(
        "check-witness", help="check every witnessed checkpoint against the log"
    )
    check.add_argument("witness", help="witness file PATH or http(s) URL of a witness server")
    _add_public_keys(check)
    check.add_argument("--log-id", required=True, help="the log to check")
    _add_log_options(check)

    serve = commands.add_parser("serve-witness", help="run an HTTP witness server")
    serve.add_argument("--store", type=Path, required=True, metavar="PATH", help="witness file")
    _add_public_keys(serve)
    serve.add_argument("--log-id", help="accept checkpoints of this log only")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8090)

    args = parser.parse_args(argv)
    if args.command == "check-witness" and args.file is None and args.database_url is None:
        args.database_url = os.environ.get("DATABASE_URL")
        if not args.database_url:
            parser.error("no log given: pass --database-url or --file, or set DATABASE_URL")
    if args.command == "create" and args.file is None and args.database_url is None:
        args.database_url = os.environ.get("DATABASE_URL")
        if not args.database_url:
            parser.error("no log given: pass --database-url or --file, or set DATABASE_URL")
    if args.command == "create" and args.sequence is not None and args.sequence < 1:
        parser.error("--sequence must be at least 1")
    return args


def _passphrase() -> bytes | None:
    value = os.environ.get(PASSPHRASE_ENV)
    return value.encode("utf-8") if value else None


def _keygen(args: argparse.Namespace) -> int:
    for path in (args.private_key, args.public_key):
        if path.exists():
            raise _UsageError(f"{path} already exists; not overwriting it")
    key = generate_private_key()
    write_private_key(args.private_key, key, _passphrase())
    write_public_key(args.public_key, key.public_key())
    print(f"key_id {key_id(key.public_key())}")
    return 0


def _write_atomically(path: Path, text: str) -> None:
    directory = path.parent if str(path.parent) else Path(".")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _create(args: argparse.Namespace) -> int:
    private_key = load_private_key(args.key, _passphrase())
    with open_source(args.database_url, args.file) as source:
        try:
            link = head_link(source, args.sequence)
        except CheckpointError as exc:
            print(f"FAILED: {exc}", file=sys.stderr)
            return 1
    signed = sign_checkpoint(Checkpoint.for_link(link, args.log_id), private_key)
    if args.output is None:
        sys.stdout.write(signed.to_json())
    else:
        _write_atomically(args.output, signed.to_json())
    print(
        f"checkpoint {args.log_id} sequence {link.sequence} entry_hash {link.entry_hash}",
        file=sys.stderr,
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    keys = [load_public_key(path) for path in args.public_key]
    text = _read_text(args.checkpoint)
    try:
        checkpoint = verify_checkpoint(SignedCheckpoint.from_json(text), keys, log_id=args.log_id)
        against = ""
        if args.database_url is not None or args.file is not None:
            with open_source(args.database_url, args.file) as source:
                check_against_log(checkpoint, source)
            against = "; the log matches it"
    except CheckpointError as exc:
        print(f"FAILED: {exc}")
        return 1
    print(
        f"OK: checkpoint of {checkpoint.log_id} at sequence {checkpoint.sequence} "
        f"(issued {checkpoint.issued_at}), signature valid{against}"
    )
    return 0


def _is_url(target: str) -> bool:
    return target.startswith(("http://", "https://"))


def _read_text(name: str) -> str:
    if name == "-":
        return sys.stdin.read()
    with open(name, encoding="utf-8") as stream:
        return stream.read()


def _publish(args: argparse.Namespace) -> int:
    keys = [load_public_key(path) for path in args.public_key]
    text = _read_text(args.checkpoint)
    witness: Witness
    try:
        signed = SignedCheckpoint.from_json(text)
        # Check locally first so a bad checkpoint never leaves this host.
        checkpoint = verify_checkpoint(signed, keys, log_id=args.log_id)
        if _is_url(args.witness):
            witness = HttpWitness(args.witness, token=os.environ.get(WITNESS_TOKEN_ENV) or None)
        else:
            witness = FileWitness(args.witness, keys, log_id=args.log_id)
        stored = witness.submit(signed)
    except CheckpointError as exc:
        print(f"FAILED: {exc}")
        return 1
    what = "stored" if stored else "already witnessed"
    print(f"OK: checkpoint of {checkpoint.log_id} at sequence {checkpoint.sequence} {what}")
    return 0


def _check_witness(args: argparse.Namespace) -> int:
    keys = [load_public_key(path) for path in args.public_key]
    try:
        if _is_url(args.witness):
            witnessed = HttpWitness(args.witness).entries(args.log_id)
        else:
            witnessed = FileWitness(args.witness, keys).entries()
        with open_source(args.database_url, args.file) as source:
            count = check_witnessed(witnessed, source, keys, log_id=args.log_id)
    except CheckpointError as exc:
        print(f"FAILED: {exc}")
        return 1
    if count == 0:
        print(f"FAILED: the witness holds no checkpoint of {args.log_id}")
        return 1
    print(f"OK: all {count} witnessed checkpoints of {args.log_id} match the log")
    return 0


def _serve_witness(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from .witness_server import create_witness_app
    except ImportError as exc:
        raise _UsageError(
            f"the witness server needs 'tamper-evident-audit[service]': {exc}"
        ) from exc
    keys = [load_public_key(path) for path in args.public_key]
    witness = FileWitness(args.store, keys, log_id=args.log_id)
    witness.entries()  # fail now, not on the first request, if the file is unreadable
    token = os.environ.get(WITNESS_TOKEN_ENV) or None
    if token is None:
        print(f"warning: ${WITNESS_TOKEN_ENV} is not set; anyone may submit", file=sys.stderr)
    app = create_witness_app(witness, token=token)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    commands = {
        "keygen": _keygen,
        "create": _create,
        "verify": _verify,
        "publish": _publish,
        "check-witness": _check_witness,
        "serve-witness": _serve_witness,
    }
    try:
        return commands[args.command](args)
    # CheckpointError here comes from key files that cannot be used; checkpoint and log
    # problems are reported (exit status 1) by the commands themselves.
    except (CheckpointError, OSError, SourceError, _UsageError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
