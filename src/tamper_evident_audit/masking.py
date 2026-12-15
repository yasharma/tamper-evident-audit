"""Masking of secrets and personal data in event ``details``, applied before sending.

Audit logs are append-only by design, so a password or a customer's email address that
reaches the log can never be removed from it. Masking therefore runs on the sender,
before the event is validated, hashed and sent::

    from tamper_evident_audit.masking import Masker

    Masker().mask({"user": "u-1", "password": "hunter2", "note": "mail bob@example.com"})
    # {"user": "u-1", "password": "[REDACTED]", "note": "mail [REDACTED:email]"}

Three kinds of rule are applied, recursively through objects and arrays:

* **Secret keys.** A value whose key names a secret (``password``, ``api_key``,
  ``Authorization``, ``client_secret``, ...) is replaced by :data:`REDACTED`, whatever its
  type (only ``null`` is kept).
* **Personal-data keys.** Each string or number under a key naming personal data
  (``email``, ``phone``, ``date_of_birth``, ...) is replaced by :data:`REDACTED`, or, if a
  ``pseudonym_key`` is configured, by a keyed HMAC-SHA256 pseudonym, so equal values can
  still be correlated without being revealed. ``null`` and booleans are kept.
* **Value patterns.** Inside every other string, well-known secret and personal-data
  shapes (PEM private keys, JWTs, ``Bearer``/``Basic`` credentials, passwords in URLs,
  email addresses, Luhn-valid card numbers) are replaced by ``[REDACTED:<rule>]``.

Masking is deterministic, so retrying or re-enqueuing the same input gives the same
event bytes. It is a safety net, not a substitute for not putting sensitive data in
``details`` in the first place.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .canonical import canonicalize

__all__ = [
    "DEFAULT_MASKER",
    "DEFAULT_PERSONAL_KEYS",
    "DEFAULT_SECRET_KEYS",
    "DEFAULT_VALUE_RULES",
    "PSEUDONYM_PREFIX",
    "REDACTED",
    "Masker",
    "ValueRule",
    "luhn_valid",
]

#: Replacement for a value under a secret or personal-data key.
REDACTED = "[REDACTED]"

#: Prefix of a pseudonym produced when a ``pseudonym_key`` is configured.
PSEUDONYM_PREFIX = "pseudonym:"

#: Nesting deeper than this is replaced wholesale by :data:`REDACTED` (the event schema
#: rejects anything this deep anyway; this only bounds recursion on hostile input).
MAX_MASK_DEPTH = 32

#: Key terms naming secrets. Keys are compared after lowercasing and dropping every
#: character that is not a letter or digit, so ``"X-Api-Key"`` and ``"apiKey"`` both
#: become ``"apikey"``. Terms of five or more characters match anywhere in the key;
#: shorter terms must equal one whole word of it (see :meth:`Masker.key_class`).
DEFAULT_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "signingkey",
        "encryptionkey",
        "authorization",
        "credential",
        "cookie",
        "sessionid",
        "otp",
        "pin",
        "cvv",
        "cvc",
    }
)

#: Key terms naming personal data, matched like :data:`DEFAULT_SECRET_KEYS`.
DEFAULT_PERSONAL_KEYS: frozenset[str] = frozenset(
    {
        "email",
        "phone",
        "mobile",
        "msisdn",
        "ssn",
        "socialsecurity",
        "nationalid",
        "taxid",
        "passport",
        "driverlicense",
        "driverslicense",
        "dateofbirth",
        "birthdate",
        "dob",
        "iban",
        "cardnumber",
        "creditcard",
        "streetaddress",
        "postaladdress",
        "homeaddress",
    }
)


def luhn_valid(digits: str) -> bool:
    """Return ``True`` if the decimal digits in ``digits`` pass the Luhn checksum."""
    numbers = [int(c) for c in digits if c.isdigit()]
    if not numbers:
        return False
    total = 0
    for index, digit in enumerate(reversed(numbers)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass(frozen=True, slots=True)
class ValueRule:
    """Replace every match of ``pattern`` in a string with ``[REDACTED:<name>]``.

    ``accept``, if given, is called with each matched text and the match is only
    replaced when it returns ``True`` (e.g. a checksum, to avoid masking order numbers).
    """

    name: str
    pattern: re.Pattern[str]
    accept: Callable[[str], bool] | None = None

    @property
    def replacement(self) -> str:
        return f"[REDACTED:{self.name}]"

    def apply(self, text: str) -> str:
        """Return ``text`` with every accepted match replaced."""

        def substitute(match: re.Match[str]) -> str:
            found = match.group(0)
            if self.accept is not None and not self.accept(found):
                return found
            return self.replacement

        return self.pattern.sub(substitute, text)


#: Patterns masked inside any string value. Order matters: earlier rules run first, so
#: a password inside a URL is removed before the email rule could see ``user@host``.
DEFAULT_VALUE_RULES: tuple[ValueRule, ...] = (
    ValueRule(
        "private-key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
    ),
    ValueRule("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")),
    ValueRule(
        "credential",
        # The token must hold a digit or symbol, so prose like "Bearer authentication"
        # is left alone.
        re.compile(
            r"\b(?:Bearer|Basic)\s+(?=[A-Za-z0-9._~+/-]*[0-9._~+/-])[A-Za-z0-9._~+/-]{8,}=*",
            re.IGNORECASE,
        ),
    ),
    ValueRule("url-password", re.compile(r"(?<=://)[^\s/:@]*:[^\s/@]+(?=@)")),
    ValueRule(
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    ),
    ValueRule("card", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"), luhn_valid),
)

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_SHORT_TERM = 5


def _normalise_terms(terms: Iterable[str]) -> frozenset[str]:
    normalised = frozenset(_NON_ALNUM.sub("", t.lower()) for t in terms)
    if "" in normalised:
        raise ValueError("key terms must contain at least one letter or digit")
    return normalised


def _key_matches(key: str, terms: frozenset[str]) -> bool:
    words = [w for w in _NON_ALNUM.split(_CAMEL_BOUNDARY.sub(" ", key).lower()) if w]
    compact = "".join(words)
    whole = set(words)
    return any(t in whole if len(t) < _SHORT_TERM else t in compact for t in terms)


class Masker:
    """Masks secrets and personal data in a ``details`` mapping; see the module docs.

    ``secret_keys``, ``personal_keys`` and ``value_rules`` replace the defaults;
    ``extra_secret_keys`` and ``extra_personal_keys`` add to them. Keys in
    ``allow_keys`` (compared case-insensitively, ignoring punctuation) are never masked
    by key, though their string values still pass through the value rules.
    ``pseudonym_key`` (at least 16 bytes) turns personal-data values into stable
    pseudonyms instead of :data:`REDACTED`; keep it secret and the same across senders
    that need to correlate.

    A masker holds no mutable state and can be shared between threads.
    """

    def __init__(
        self,
        *,
        secret_keys: Iterable[str] = DEFAULT_SECRET_KEYS,
        personal_keys: Iterable[str] = DEFAULT_PERSONAL_KEYS,
        extra_secret_keys: Iterable[str] = (),
        extra_personal_keys: Iterable[str] = (),
        allow_keys: Iterable[str] = (),
        value_rules: Iterable[ValueRule] = DEFAULT_VALUE_RULES,
        pseudonym_key: bytes | None = None,
    ) -> None:
        if pseudonym_key is not None and len(pseudonym_key) < 16:
            raise ValueError("pseudonym_key must be at least 16 bytes")
        self.secret_keys = _normalise_terms([*secret_keys, *extra_secret_keys])
        self.personal_keys = _normalise_terms([*personal_keys, *extra_personal_keys])
        self.allow_keys = _normalise_terms(allow_keys)
        self.value_rules = tuple(value_rules)
        self._pseudonym_key = pseudonym_key

    def key_class(self, key: str) -> str | None:
        """Return ``"secret"``, ``"personal"`` or ``None`` for a ``details`` key.

        The key is split into words at separators and camelCase boundaries. A term
        shorter than five characters (``pin``, ``dob``) must equal a whole word; a
        longer one (``password``) may appear anywhere in the words joined together, so
        ``db_password`` and ``userPassword`` match but ``shipping`` does not match
        ``pin``.
        """
        if _NON_ALNUM.sub("", key.lower()) in self.allow_keys:
            return None
        if _key_matches(key, self.secret_keys):
            return "secret"
        if _key_matches(key, self.personal_keys):
            return "personal"
        return None

    def pseudonym(self, value: Any) -> str:
        """Return the keyed pseudonym of a JSON value (requires ``pseudonym_key``)."""
        if self._pseudonym_key is None:
            raise ValueError("no pseudonym_key configured")
        data = value.encode("utf-8") if isinstance(value, str) else canonicalize(value)
        digest = hmac.new(self._pseudonym_key, data, hashlib.sha256).hexdigest()
        return PSEUDONYM_PREFIX + digest[:32]

    def mask_text(self, text: str) -> str:
        """Apply the value rules to one string."""
        for rule in self.value_rules:
            text = rule.apply(text)
        return text

    def mask(self, details: Mapping[str, Any]) -> dict[str, Any]:
        """Return a masked deep copy of ``details``; the input is not modified."""
        return self._mask_object(details, 0)

    def _mask_object(self, data: Mapping[Any, Any], depth: int) -> dict[Any, Any]:
        out: dict[Any, Any] = {}
        for key, value in data.items():
            kind = self.key_class(key) if isinstance(key, str) else None
            if kind == "secret" and value is not None:
                out[key] = REDACTED
            elif kind == "personal":
                out[key] = self._mask_personal(value, depth + 1)
            else:
                out[key] = self._mask_value(value, depth + 1)
        return out

    def _mask_personal(self, value: Any, depth: int) -> Any:
        """Mask a value under a personal-data key, leaf by leaf.

        ``null`` and booleans (``email_verified: true``) carry no personal data and are
        kept; structured values keep their shape so the event stays readable.
        """
        if depth > MAX_MASK_DEPTH:
            return REDACTED
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, Mapping):
            return {k: self._mask_personal(v, depth + 1) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [self._mask_personal(v, depth + 1) for v in value]
        if self._pseudonym_key is None:
            return REDACTED
        try:
            return self.pseudonym(value)
        except (TypeError, ValueError):  # not JSON; validation will report it
            return REDACTED

    def _mask_value(self, value: Any, depth: int) -> Any:
        if depth > MAX_MASK_DEPTH:
            return REDACTED
        if isinstance(value, str):
            return self.mask_text(value)
        if isinstance(value, Mapping):
            return self._mask_object(value, depth)
        if isinstance(value, list | tuple):
            return [self._mask_value(v, depth + 1) for v in value]
        return value


#: The masker the client and outbox use unless told otherwise.
DEFAULT_MASKER = Masker()
