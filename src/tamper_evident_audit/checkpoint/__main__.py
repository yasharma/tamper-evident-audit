"""Command line: ``python -m tamper_evident_audit.checkpoint {keygen,create,verify}``.

Exit status: 0 on success, 1 if a checkpoint cannot be issued or does not verify,
2 for usage errors, unreadable files and database errors.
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

__all__ = ["PASSPHRASE_ENV", "main"]

#: Environment variable holding the private key's passphrase, if it is encrypted.
PASSPHRASE_ENV = "AUDIT_CHECKPOINT_PASSPHRASE"  # noqa: S105 - a variable name, not a secret


class _UsageError(Exception):
    """A problem with the input files or environment (exit status 2)."""


def _add_log_options(parser: argparse.ArgumentParser) -> None:
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--database-url", help="libpq connection string or URL")
    where.add_argument(
        "--file", metavar="PATH", help="JSON Lines export of the read API ('-' for stdin)"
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
    verify.add_argument(
        "--public-key",
        type=Path,
        action="append",
        required=True,
        metavar="PATH",
        help="trusted public key (repeat for several)",
    )
    verify.add_argument("--log-id", help="require the checkpoint to be for this log")
    _add_log_options(verify)

    args = parser.parse_args(argv)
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
    if args.checkpoint == "-":
        text = sys.stdin.read()
    else:
        with open(args.checkpoint, encoding="utf-8") as stream:
            text = stream.read()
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


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    commands = {"keygen": _keygen, "create": _create, "verify": _verify}
    try:
        return commands[args.command](args)
    # CheckpointError here comes from key files that cannot be used; checkpoint and log
    # problems are reported (exit status 1) by the commands themselves.
    except (CheckpointError, OSError, SourceError, _UsageError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
