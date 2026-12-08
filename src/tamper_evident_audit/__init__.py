"""tamper-evident-audit: a centralised, tamper-evident audit log."""

from importlib.metadata import PackageNotFoundError, version

from .errors import FieldError, ValidationError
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
    "Context",
    "FieldError",
    "Outcome",
    "Resource",
    "ValidationError",
    "__version__",
]
