"""Egress allowlist: the only destinations the forwarder may connect to.

The forwarder reads the whole audit log, so a mistyped or injected destination could
leak it. Every destination is therefore checked against an explicit allowlist before
any connection is made, and nothing is allowed by default.

An entry is ``HOST:PORT`` where ``HOST`` is one of:

* a DNS name, matched exactly and case-insensitively (``siem.example.org:6514``);
* a wildcard ``*.example.org``, matching any name *below* ``example.org`` (not
  ``example.org`` itself);
* an IP address or CIDR network (``192.0.2.10:514``, ``10.0.0.0/8:514``,
  ``[2001:db8::/32]:443``), matched against IP-literal destinations only.

``PORT`` is a number or ``*`` for any port. Names are matched as given; the forwarder
connects to the name, so whoever controls that name's DNS controls where it resolves.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

__all__ = ["AllowRule", "EgressAllowlist", "EgressDenied"]

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class EgressDenied(PermissionError):
    """Raised when a destination is not on the egress allowlist."""


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _normalise_name(host: str) -> str:
    return host.lower().rstrip(".")


@dataclass(frozen=True, slots=True)
class AllowRule:
    """One allowlist entry: a name, wildcard or network, and a port (``None`` = any)."""

    port: int | None
    name: str | None = None
    wildcard: bool = False
    network: IPNetwork | None = None

    @classmethod
    def parse(cls, entry: str) -> AllowRule:
        """Parse ``HOST:PORT`` (see the module docstring). Raises :class:`ValueError`."""
        text = entry.strip()
        if text.startswith("["):
            host, sep, rest = text[1:].partition("]")
            if not sep or not rest.startswith(":"):
                raise ValueError(f"allowlist entry {entry!r} must be [ADDRESS]:PORT")
            port_text = rest[1:]
        else:
            host, sep, port_text = text.rpartition(":")
            if not sep or not host:
                raise ValueError(f"allowlist entry {entry!r} must be HOST:PORT")
            if ":" in host:
                raise ValueError(f"allowlist entry {entry!r}: put IPv6 addresses in brackets")
        port = _parse_port(port_text, entry)
        try:
            return cls(port, network=ipaddress.ip_network(host, strict=True))
        except ValueError:
            pass
        name = _normalise_name(host)
        wildcard = name.startswith("*.")
        if wildcard:
            name = name[2:]
        if not _NAME.fullmatch(name):
            raise ValueError(f"allowlist entry {entry!r}: {host!r} is not a host name or network")
        return cls(port, name=name, wildcard=wildcard)

    def allows(self, host: str, port: int) -> bool:
        """Whether this rule allows connecting to ``host`` on ``port``."""
        if self.port is not None and self.port != port:
            return False
        address = _parse_ip(host)
        if self.network is not None:
            return address is not None and address in self.network
        if address is not None:
            return False
        name = _normalise_name(host)
        if self.wildcard:
            return name.endswith("." + (self.name or ""))
        return name == self.name

    def __str__(self) -> str:
        if self.network is not None:
            host = str(self.network)
            host = f"[{host}]" if self.network.version == 6 else host
        else:
            host = f"*.{self.name}" if self.wildcard else str(self.name)
        return f"{host}:{'*' if self.port is None else self.port}"


def _parse_port(text: str, entry: str) -> int | None:
    if text == "*":
        return None
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"allowlist entry {entry!r}: port must be 1-65535 or '*'")
    return int(text)


class EgressAllowlist:
    """A set of :class:`AllowRule`; a destination is allowed if any rule allows it."""

    def __init__(self, rules: Iterable[AllowRule]) -> None:
        self.rules: tuple[AllowRule, ...] = tuple(rules)

    @classmethod
    def parse(cls, entries: Iterable[str]) -> EgressAllowlist:
        """Build an allowlist from ``HOST:PORT`` strings; blank entries are skipped."""
        return cls(AllowRule.parse(e) for e in entries if e.strip())

    def allows(self, host: str, port: int) -> bool:
        """Whether connecting to ``host`` on ``port`` is allowed."""
        return any(rule.allows(host, port) for rule in self.rules)

    def check(self, host: str, port: int) -> None:
        """Raise :class:`EgressDenied` unless ``host:port`` is allowed."""
        if not self.allows(host, port):
            shown = f"[{host}]" if ":" in host else host
            raise EgressDenied(f"destination {shown}:{port} is not on the egress allowlist")
