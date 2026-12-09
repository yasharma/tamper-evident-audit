# Canonical JSON (RFC 8785)

To hash an event, every party must turn the same data into the same bytes. The library
uses the JSON Canonicalization Scheme, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785),
which any language can implement independently.

```python
from tamper_evident_audit import canonicalize, canonicalize_str

canonicalize({"b": [1.0, 1e21], "a": "€"})
# b'{"a":"\xe2\x82\xac","b":[1,1e+21]}'

canonicalize_str({"b": 0.000001, "a": None})
# '{"a":null,"b":0.000001}'
```

`canonicalize()` returns UTF-8 bytes (what gets hashed); `canonicalize_str()` returns the
same text as a `str`.

## Rules

- **No whitespace** between tokens.
- **Object members are sorted by name, comparing UTF-16 code units.** This is not the
  same as Python's default string order: characters outside the Basic Multilingual
  Plane (such as emoji) sort *before* characters in U+E000–U+FFFF.
- **Strings** are escaped exactly like ECMAScript `JSON.stringify`: `\"`, `\\`, `\b`,
  `\f`, `\n`, `\r`, `\t`, other characters below U+0020 as lowercase `\u00xx`;
  everything else (including `/`, U+007F and non-ASCII) is written as-is in UTF-8.
- **Numbers** are IEEE 754 doubles written in the ECMAScript `Number.prototype.toString`
  format: the shortest digits that round-trip, `1` not `1.0`, `-0` as `0`, plain
  notation between `1e-6` and `1e21`, exponent form like `1e+21` and `1e-7` outside it.

## What is rejected

The input must be I-JSON ([RFC 7493](https://www.rfc-editor.org/rfc/rfc7493)), otherwise
`CanonicalJSONError` is raised with the path of the bad value:

- `NaN` and infinities;
- integers outside ±(2^53 − 1), which would lose precision as doubles;
- strings or keys with lone surrogates;
- non-string object keys and non-JSON types (`bytes`, `set`, custom objects …).

Values that pass `AuditEvent` validation always canonicalise, so
`canonicalize(event.to_dict())` never fails.

## Tests

`tests/test_canonical.py` checks the main example (text and UTF-8 bytes), the sorting
example and every number in Appendix B of the RFC, plus a randomised round-trip test of
the number formatter.
