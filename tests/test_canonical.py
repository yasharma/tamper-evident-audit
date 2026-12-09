"""Tests for RFC 8785 canonical JSON, including the examples published in the RFC."""

from __future__ import annotations

import json
import math
import random
import struct
from collections import OrderedDict
from typing import Any

import pytest

from tamper_evident_audit import AuditEvent, CanonicalJSONError, canonicalize, canonicalize_str
from tamper_evident_audit.canonical import format_number

# The RFC inputs are JSON text full of backslash-u escapes. They are written with a "%u"
# placeholder so no tool or editor can silently turn them into literal characters.
_BACKSLASH_U = "\\" + "u"

EURO = "\N{EURO SIGN}"
DALET = "\N{HEBREW LETTER DALET WITH DAGESH}"
GRIN = "\N{GRINNING FACE}"


def _rfc_text(template: str) -> str:
    return template.replace("%u", _BACKSLASH_U)


# --- RFC 8785 section 3.2.2 / 3.2.4: the main example ---------------------------

RFC_MAIN_INPUT = _rfc_text(
    r"""
{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "%u20ac$%u000F%u000aA'%u0042%u0022%u005c\\\"\/",
  "literals": [null, true, false]
}
"""
)

RFC_MAIN_OUTPUT = _rfc_text(
    r'{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    r'"string":"EURO$%u000f\nA'
    r"""'B\"\\\\\"/"}"""
).replace("EURO", EURO)

RFC_MAIN_UTF8_HEX = """
7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72
75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a
5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31
65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37
5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30
30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d
"""


def test_rfc_main_example_text():
    assert canonicalize_str(json.loads(RFC_MAIN_INPUT)) == RFC_MAIN_OUTPUT


def test_rfc_main_example_utf8_bytes():
    assert canonicalize(json.loads(RFC_MAIN_INPUT)) == bytes.fromhex(RFC_MAIN_UTF8_HEX)


# --- RFC 8785 section 3.2.3: sorting by UTF-16 code units -----------------------

RFC_SORT_INPUT = _rfc_text(
    r"""
{
  "%u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "%ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "%ud83d%ude00": "Emoji: Grinning Face",
  "%u0080": "Control",
  "%u00f6": "Latin Small Letter O With Diaeresis"
}
"""
)

RFC_SORT_ORDER = [
    "Carriage Return",
    "One",
    "Control",
    "Latin Small Letter O With Diaeresis",
    "Euro Sign",
    "Emoji: Grinning Face",
    "Hebrew Letter Dalet With Dagesh",
]


def test_rfc_sorting_example():
    out = json.loads(canonicalize(json.loads(RFC_SORT_INPUT)), object_pairs_hook=OrderedDict)
    assert list(out.values()) == RFC_SORT_ORDER


def test_sorting_differs_from_code_point_order_outside_bmp():
    # U+1F600 is the surrogate pair D83D DE00, which sorts before U+FB33 in UTF-16.
    value = {DALET: 1, GRIN: 2}
    assert canonicalize_str(value) == f'{{"{GRIN}":2,"{DALET}":1}}'
    assert sorted(value) == [DALET, GRIN]  # plain code point order would be wrong


# --- RFC 8785 appendix B: number serialisation ----------------------------------

RFC_NUMBERS = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


def _double(hex_bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(hex_bits))[0]


@pytest.mark.parametrize(("hex_bits", "expected"), RFC_NUMBERS)
def test_rfc_number_examples(hex_bits: str, expected: str):
    assert format_number(_double(hex_bits)) == expected
    assert canonicalize_str([_double(hex_bits)]) == f"[{expected}]"


@pytest.mark.parametrize("hex_bits", ["7fffffffffffffff", "7ff0000000000000", "fff0000000000000"])
def test_rfc_non_finite_numbers_are_rejected(hex_bits: str):
    with pytest.raises(CanonicalJSONError, match="finite"):
        canonicalize(_double(hex_bits))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1.0, "1"),
        (-1.5, "-1.5"),
        (100.0, "100"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.5e-7, "1.5e-7"),
        (123456.789, "123456.789"),
        (0.1, "0.1"),
    ],
)
def test_number_layout_boundaries(value: float, expected: str):
    assert format_number(value) == expected


def test_numbers_round_trip_exactly():
    rng = random.Random(8785)  # noqa: S311 - reproducible test data, not cryptography
    for _ in range(5000):
        value = _double(rng.getrandbits(64).to_bytes(8, "big").hex())
        if not math.isfinite(value):
            continue
        assert float(format_number(value)) == value


# --- strings --------------------------------------------------------------------


def test_string_escaping_matches_ecmascript():
    others = "\x7f\N{LINE SEPARATOR}\N{LATIN SMALL LETTER E WITH ACUTE}" + GRIN
    value = '"\\/\b\f\n\r\t\x00\x1f' + others
    expected = '"\\"\\\\/\\b\\f\\n\\r\\t' + _rfc_text("%u0000%u001f") + others + '"'
    assert canonicalize_str(value) == expected
    assert canonicalize(value) == expected.encode("utf-8")


def test_lone_surrogates_are_rejected_with_path():
    with pytest.raises(CanonicalJSONError) as info:
        canonicalize({"a": ["ok", chr(0xD800)]})
    assert info.value.path == "a[1]"


def test_lone_surrogate_key_is_rejected():
    with pytest.raises(CanonicalJSONError, match="surrogate"):
        canonicalize({chr(0xDC00): 1})


# --- structure and types ----------------------------------------------------------


def test_no_whitespace_and_nested_sorting():
    value = {"b": [1, {"z": None, "a": True}], "a": {}, "c": []}
    assert canonicalize_str(value) == '{"a":{},"b":[1,{"a":true,"z":null}],"c":[]}'


def test_tuples_are_arrays_and_insertion_order_is_ignored():
    assert canonicalize({"x": (1, 2)}) == canonicalize({"x": [1, 2]})
    assert canonicalize({"a": 1, "b": 2}) == canonicalize({"b": 2, "a": 1})


def test_integers_and_equal_floats_agree():
    assert canonicalize([3, 3.0, -0.0, True]) == b"[3,3,0,true]"


@pytest.mark.parametrize("value", [2**53, -(2**53), 10**30])
def test_unsafe_integers_are_rejected(value: int):
    with pytest.raises(CanonicalJSONError, match="safe range"):
        canonicalize({"n": value})


@pytest.mark.parametrize("value", [b"bytes", {1, 2}, object(), {1: "non-string key"}])
def test_non_json_values_are_rejected(value: Any):
    with pytest.raises(CanonicalJSONError):
        canonicalize(value)


def test_output_parses_back_to_same_data():
    value = {
        "k": ["x", 1, 2.5, None, {"n": False}],
        "\N{LATIN SMALL LETTER U WITH DIAERESIS}": "\x07",
    }
    assert json.loads(canonicalize(value)) == value


def test_audit_event_canonical_form_is_stable():
    data = {
        "event_id": "0b6c3a2e-5f1d-4c7a-9e8b-2d4f6a8c0e1f",
        "occurred_at": "2024-01-31T14:00:00+02:00",
        "actor": {"type": "user", "id": "u-123"},
        "action": "document.delete",
        "resource": {"type": "document", "id": "doc-42"},
        "outcome": "success",
        "context": {"source": "files-api"},
        "details": {"b": 1.0, "a": [1e21]},
    }
    first = canonicalize(AuditEvent.from_dict(data).to_dict())
    reordered = dict(reversed(list(data.items())))
    assert canonicalize(AuditEvent.from_dict(reordered).to_dict()) == first
    text = first.decode()
    assert '"details":{"a":[1e+21],"b":1}' in text
    assert '"occurred_at":"2024-01-31T12:00:00.000000Z"' in text
