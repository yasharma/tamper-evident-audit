"""tamper-evident-audit: a centralised, tamper-evident audit log."""

from importlib.metadata import PackageNotFoundError, version

from .canonical import canonicalize, canonicalize_str
from .chain import GENESIS_HASH, ChainLink, HashChain, entry_hash, event_digest, verify_chain
from .errors import CanonicalJSONError, ChainError, FieldError, MigrationError, ValidationError
from .masking import REDACTED, Masker
from .schema import SCHEMA_VERSION, Actor, ActorType, AuditEvent, Context, Outcome, Resource

try:
    __version__ = version("tamper-evident-audit")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0"

__all__ = [
    "SCHEMA_VERSION",
    "Actor",
    "ActorType",
    "AuditEvent",
    "CanonicalJSONError",
    "ChainError",
    "ChainLink",
    "Context",
    "FieldError",
    "GENESIS_HASH",
    "REDACTED",
    "HashChain",
    "Masker",
    "MigrationError",
    "Outcome",
    "Resource",
    "ValidationError",
    "__version__",
    "canonicalize",
    "canonicalize_str",
    "entry_hash",
    "event_digest",
    "verify_chain",
]
