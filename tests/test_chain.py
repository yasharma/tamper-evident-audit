"""Tests for the hash chain and its published test vectors."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from tamper_evident_audit import (
    GENESIS_HASH,
    AuditEvent,
    ChainError,
    ChainLink,
    HashChain,
    canonicalize_str,
    entry_hash,
    event_digest,
    verify_chain,
)
from tamper_evident_audit.chain import EVENT_TAG, LINK_TAG

VECTORS_PATH = Path(__file__).resolve().parent.parent / "test-vectors" / "hash-chain-v1.json"
VECTORS: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
ENTRIES: list[dict[str, Any]] = VECTORS["entries"]


def _link(data: dict[str, Any]) -> ChainLink:
    return ChainLink(**data)


def _pairs() -> list[tuple[dict[str, Any], ChainLink]]:
    return [(copy.deepcopy(e["input"]), _link(e["link"])) for e in ENTRIES]


# --- published vectors ----------------------------------------------------------


def test_vector_header_matches_library():
    assert VECTORS["hash"] == "SHA-256"
    assert VECTORS["event_tag"].encode() == EVENT_TAG
    assert VECTORS["link_tag"].encode() == LINK_TAG
    assert VECTORS["genesis_hash"] == GENESIS_HASH


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: str(e["link"]["sequence"]))
def test_vector_canonical_event(entry: dict[str, Any]):
    event = AuditEvent.from_dict(entry["input"])
    assert canonicalize_str(event.to_dict()) == entry["canonical_event"]


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: str(e["link"]["sequence"]))
def test_vector_hashes_from_first_principles(entry: dict[str, Any]):
    """Recompute each vector with only hashlib, as another implementation would."""
    link = entry["link"]
    digest = hashlib.sha256(
        VECTORS["event_tag"].encode() + entry["canonical_event"].encode("utf-8")
    ).hexdigest()
    assert digest == link["event_digest"]
    body = (
        f'{{"event_digest":"{link["event_digest"]}",'
        f'"prev_hash":"{link["prev_hash"]}",'
        f'"sequence":{link["sequence"]}}}'
    )
    assert (
        hashlib.sha256(VECTORS["link_tag"].encode() + body.encode()).hexdigest()
        == link["entry_hash"]
    )


def test_vector_chain_built_by_library():
    chain = HashChain()
    for entry in ENTRIES:
        assert chain.append(entry["input"]).to_dict() == entry["link"]
    assert chain.head is not None
    assert chain.head.entry_hash == ENTRIES[-1]["link"]["entry_hash"]


def test_vector_chain_verifies():
    last = verify_chain(_pairs())
    assert last == _link(ENTRIES[-1]["link"])


def test_vector_links_back_to_previous_entry():
    prev = GENESIS_HASH
    for i, entry in enumerate(ENTRIES, start=1):
        assert entry["link"]["sequence"] == i
        assert entry["link"]["prev_hash"] == prev
        prev = entry["link"]["entry_hash"]


# --- event digest ---------------------------------------------------------------


def test_event_digest_accepts_event_or_mapping():
    data = ENTRIES[0]["input"]
    assert event_digest(data) == event_digest(AuditEvent.from_dict(data))


def test_event_digest_is_independent_of_input_form():
    """The same instant in another zone and an upper-case IP normalise identically."""
    data = copy.deepcopy(ENTRIES[1]["input"])
    data["occurred_at"] = "2024-01-31T12:30:15.25Z"
    data["context"]["client_ip"] = "2001:db8::1"
    assert event_digest(data) == ENTRIES[1]["link"]["event_digest"]


def test_event_digest_changes_with_any_field():
    data = copy.deepcopy(ENTRIES[1]["input"])
    data["details"]["pages"] = 13
    assert event_digest(data) != ENTRIES[1]["link"]["event_digest"]


def test_event_digest_rejects_invalid_event():
    with pytest.raises(ValueError):
        event_digest({"action": "x"})


# --- entry hash -----------------------------------------------------------------


def test_entry_hash_depends_on_every_field():
    d = "a" * 64
    base = entry_hash(1, GENESIS_HASH, d)
    assert entry_hash(2, GENESIS_HASH, d) != base
    assert entry_hash(1, "1" * 64, d) != base
    assert entry_hash(1, GENESIS_HASH, "b" * 64) != base


def test_domain_tags_separate_event_and_link_hashes():
    assert EVENT_TAG != LINK_TAG


@pytest.mark.parametrize("sequence", [0, -1, True, 1.0, 2**53])
def test_entry_hash_rejects_bad_sequence(sequence: Any):
    with pytest.raises(ValueError, match="sequence"):
        entry_hash(sequence, GENESIS_HASH, GENESIS_HASH)


@pytest.mark.parametrize("value", ["", "A" * 64, "a" * 63, "g" * 64, None])
def test_entry_hash_rejects_bad_hex(value: Any):
    with pytest.raises(ValueError, match="prev_hash"):
        entry_hash(1, value, GENESIS_HASH)
    with pytest.raises(ValueError, match="event_digest"):
        entry_hash(1, GENESIS_HASH, value)


# --- chain builder --------------------------------------------------------------


def test_empty_chain_has_no_head():
    assert HashChain().head is None


def test_chain_can_continue_from_head():
    full = HashChain()
    for entry in ENTRIES:
        full.append(entry["input"])
    resumed = HashChain(head=_link(ENTRIES[0]["link"]))
    for entry in ENTRIES[1:]:
        resumed.append(entry["input"])
    assert resumed.head == full.head


# --- verification ---------------------------------------------------------------


def test_verify_empty_chain():
    assert verify_chain([]) is None


def test_verify_segment_from_trusted_start():
    start = _link(ENTRIES[0]["link"])
    assert verify_chain(_pairs()[1:], start=start) == _link(ENTRIES[-1]["link"])


def test_verify_segment_without_start_fails():
    with pytest.raises(ChainError, match="expected sequence 1"):
        verify_chain(_pairs()[1:])


def test_detects_edited_event():
    pairs = _pairs()
    pairs[1][0]["outcome"] = "success"
    with pytest.raises(ChainError, match="event_digest") as info:
        verify_chain(pairs)
    assert info.value.sequence == 2


def test_detects_deleted_event():
    pairs = _pairs()
    del pairs[1]
    with pytest.raises(ChainError, match="expected sequence 2"):
        verify_chain(pairs)


def test_detects_reordered_events():
    pairs = _pairs()
    pairs[1], pairs[2] = pairs[2], pairs[1]
    with pytest.raises(ChainError):
        verify_chain(pairs)


def test_detects_swapped_events_with_kept_links():
    pairs = _pairs()
    (e1, l1), (e2, l2) = pairs[1], pairs[2]
    pairs[1], pairs[2] = (e2, l1), (e1, l2)
    with pytest.raises(ChainError, match="event_digest"):
        verify_chain(pairs)


def test_detects_rewritten_link_with_recomputed_digest():
    """Rewriting an event and its digest still breaks the entry hash."""
    pairs = _pairs()
    event, link = pairs[1]
    event["outcome"] = "success"
    forged = ChainLink(link.sequence, link.prev_hash, event_digest(event), link.entry_hash)
    pairs[1] = (event, forged)
    with pytest.raises(ChainError, match="entry_hash"):
        verify_chain(pairs)


def test_detects_fully_recomputed_link():
    """Rewriting an event and recomputing its whole link breaks the next back-link."""
    pairs = _pairs()
    event, link = pairs[1]
    event["outcome"] = "success"
    pairs[1] = (event, ChainLink.create(link.sequence, link.prev_hash, event_digest(event)))
    with pytest.raises(ChainError, match="prev_hash") as info:
        verify_chain(pairs)
    assert info.value.sequence == 3


def test_detects_wrong_genesis():
    event, link = _pairs()[0]
    bad = ChainLink.create(1, "1" * 64, link.event_digest)
    with pytest.raises(ChainError, match="prev_hash"):
        verify_chain([(event, bad)])


def test_invalid_event_reported_as_chain_error():
    pairs = _pairs()
    pairs[0][0]["action"] = "Not Valid"
    with pytest.raises(ChainError, match="event is not valid") as info:
        verify_chain(pairs)
    assert info.value.sequence == 1
