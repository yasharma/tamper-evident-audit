"""Exceptions raised by the library."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FieldError:
    """One problem found while validating input.

    ``path`` is a dotted location such as ``"actor.id"`` or ``"details.items[2]"``;
    an empty string means the whole document.
    """

    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path or '<root>'}: {self.message}"


class ValidationError(ValueError):
    """Raised when input does not match the event schema.

    All problems found are collected in :attr:`errors`, so a caller can report
    every issue at once instead of fixing them one by one.
    """

    def __init__(self, errors: list[FieldError]) -> None:
        if not errors:
            raise ValueError("ValidationError needs at least one FieldError")
        self.errors: tuple[FieldError, ...] = tuple(errors)
        super().__init__("; ".join(str(e) for e in self.errors))


class CanonicalJSONError(ValueError):
    """Raised when a value cannot be written as RFC 8785 canonical JSON.

    ``path`` is the dotted location of the offending value (empty for the root).
    """

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        self.message = message
        super().__init__(f"{path or '<root>'}: {message}")


class ChainError(ValueError):
    """Raised when a hash chain fails verification.

    ``sequence`` is the sequence number of the first link that does not verify.
    """

    def __init__(self, sequence: int, message: str) -> None:
        self.sequence = sequence
        self.message = message
        super().__init__(f"link {sequence}: {message}")


class MigrationError(RuntimeError):
    """Raised when database migrations are missing, malformed or out of step."""
