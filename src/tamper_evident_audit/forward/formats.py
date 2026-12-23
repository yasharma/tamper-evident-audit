"""Wire formats for forwarded entries: a JSON record and an RFC 5424 syslog message.

A *record* has the same shape as a read API result (without ``recorded_at``)::

    {"sequence": 7, "prev_hash": "…", "event_digest": "…", "entry_hash": "…",
     "event": {…}}

so a SIEM that keeps the records can re-check them with the chain verifier.

The syslog message follows RFC 5424::

    <PRI>1 OCCURRED_AT HOSTNAME APP-NAME - ACTION [audit@32473 sequence="7" …] BOM{record}

* the facility defaults to 13 ("log audit"); the severity is 5 (notice) for
  ``success`` and ``unknown`` outcomes and 4 (warning) for ``failure`` and ``denied``;
* ``MSGID`` is the event's action (``-`` if it is longer than RFC 5424's 32 characters);
* the structured-data ID uses enterprise number 32473, which RFC 5612 reserves for
  documentation; set ``sd_id`` to one under your own enterprise number if you have one;
* ``MSG`` is a UTF-8 byte order mark followed by the record as canonical JSON.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..canonical import canonicalize
from ..chain import ChainLink
from ..schema import AuditEvent, Outcome

__all__ = [
    "DEFAULT_APP_NAME",
    "DEFAULT_SD_ID",
    "FACILITY_LOG_AUDIT",
    "check_syslog_options",
    "severity",
    "syslog_message",
    "to_record",
]

#: RFC 5424 facility 13, "log audit".
FACILITY_LOG_AUDIT = 13
#: Default ``APP-NAME`` field.
DEFAULT_APP_NAME = "tamper-evident-audit"
#: Default structured-data ID (32473 is the RFC 5612 documentation enterprise number).
DEFAULT_SD_ID = "audit@32473"

_BOM = b"\xef\xbb\xbf"
_SEVERITY = {
    Outcome.SUCCESS.value: 5,
    Outcome.UNKNOWN.value: 5,
    Outcome.FAILURE.value: 4,
    Outcome.DENIED.value: 4,
}
_PRINTUSASCII = re.compile(r"[\x21-\x7e]+")
_SD_NAME = re.compile(r"[\x21-\x7e]{1,32}")


def to_record(link: ChainLink, event: AuditEvent) -> dict[str, Any]:
    """The JSON record for one log entry."""
    return {**link.to_dict(), "event": event.to_dict()}


def severity(outcome: str) -> int:
    """RFC 5424 severity for an event outcome."""
    return _SEVERITY.get(outcome, 5)


def _header_field(value: str, max_length: int) -> str:
    """A header field: printable US-ASCII, at most ``max_length`` long, or ``-``."""
    if not value or len(value) > max_length or not _PRINTUSASCII.fullmatch(value):
        return "-"
    return value


def _sd_value(value: object) -> str:
    """Escape a structured-data parameter value (RFC 5424 section 6.3.3)."""
    text = str(value)
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def check_syslog_options(facility: int, sd_id: str) -> None:
    """Raise :class:`ValueError` unless ``facility`` is 0-23 and ``sd_id`` is a valid SD-ID."""
    if isinstance(facility, bool) or not isinstance(facility, int) or not 0 <= facility <= 23:
        raise ValueError("facility must be 0-23")
    if not _SD_NAME.fullmatch(sd_id) or any(c in sd_id for c in '= ]"'):
        raise ValueError(f"{sd_id!r} is not a valid RFC 5424 SD-ID")


def syslog_message(
    record: Mapping[str, Any],
    *,
    hostname: str,
    app_name: str = DEFAULT_APP_NAME,
    facility: int = FACILITY_LOG_AUDIT,
    sd_id: str = DEFAULT_SD_ID,
) -> bytes:
    """Render ``record`` (see :func:`to_record`) as one RFC 5424 syslog message.

    Header fields that are not printable US-ASCII or are too long become ``-``
    (RFC 5424's NILVALUE). Raises :class:`ValueError` for a bad facility or SD-ID.
    """
    check_syslog_options(facility, sd_id)
    event = record["event"]
    pri = facility * 8 + severity(event["outcome"])
    params = {
        "sequence": record["sequence"],
        "entryHash": record["entry_hash"],
        "eventId": event["event_id"],
        "outcome": event["outcome"],
    }
    sd = "[" + sd_id
    sd += "".join(f' {name}="{_sd_value(value)}"' for name, value in params.items()) + "]"
    header = " ".join(
        (
            f"<{pri}>1",
            _header_field(event["occurred_at"], 32),
            _header_field(hostname, 255),
            _header_field(app_name, 48),
            "-",
            _header_field(event["action"], 32),
            sd,
        )
    )
    return header.encode("ascii") + b" " + _BOM + canonicalize(dict(record))
