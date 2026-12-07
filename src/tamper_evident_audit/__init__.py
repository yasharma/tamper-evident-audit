"""tamper-evident-audit: a centralised, tamper-evident audit log."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("tamper-evident-audit")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0"

__all__ = ["__version__"]
