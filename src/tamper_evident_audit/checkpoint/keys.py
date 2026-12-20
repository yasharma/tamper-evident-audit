"""Ed25519 key files for checkpoints: PEM, PKCS#8 (private) and SubjectPublicKeyInfo (public).

Private keys may be passphrase-encrypted. New private key files are created with mode
``0600`` and never overwrite an existing file.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from . import CheckpointError

__all__ = [
    "generate_private_key",
    "load_private_key",
    "load_public_key",
    "write_private_key",
    "write_public_key",
]


def generate_private_key() -> Ed25519PrivateKey:
    """A new random Ed25519 signing key."""
    return Ed25519PrivateKey.generate()


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise CheckpointError(f"cannot read key file {path}: {exc}") from exc


def load_private_key(path: Path, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """Load a PEM Ed25519 private key; raises :class:`CheckpointError` on any problem."""
    try:
        key = load_pem_private_key(_read(path), password=passphrase)
    except (ValueError, TypeError) as exc:
        raise CheckpointError(f"key file {path} is not a usable private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError(f"key file {path} is not an Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load a PEM Ed25519 public key; raises :class:`CheckpointError` on any problem."""
    try:
        key = load_pem_public_key(_read(path))
    except (ValueError, TypeError) as exc:
        raise CheckpointError(f"key file {path} is not a usable public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError(f"key file {path} is not an Ed25519 public key")
    return key


def _create(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def write_private_key(path: Path, key: Ed25519PrivateKey, passphrase: bytes | None = None) -> None:
    """Write ``key`` as PEM PKCS#8 to a new file with mode 0600 (encrypted if a
    ``passphrase`` is given). Raises :class:`FileExistsError` if ``path`` exists."""
    encryption = BestAvailableEncryption(passphrase) if passphrase else NoEncryption()
    _create(path, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption), 0o600)


def write_public_key(path: Path, key: Ed25519PublicKey) -> None:
    """Write ``key`` as PEM SubjectPublicKeyInfo to a new file (mode 0644)."""
    _create(path, key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo), 0o644)
