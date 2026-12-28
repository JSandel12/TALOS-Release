"""Tests for the multi-channel artifact record (`ml_engine.sensitivity.evidence`)."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml_engine.sensitivity.evidence import (  # noqa: E402
    CHANNELS, CLASS_PRIORITY, MINTING, add_evidence, evidence_for, minting, new_record, resolve,
    verdict,
)


def rec(**evidence):
    """A record with one entry per keyword: `channel=label`."""
    r = new_record("/workspace/x")
    for channel, label in evidence.items():
        add_evidence(r, channel, label)
    return r


def test_empty_record_has_no_evidence_and_no_label():
    v = resolve(new_record("/workspace/x"))
    assert v["label"] is None and v["basis"] == "no_evidence"


def test_content_alone_mints():
    """The whole point: content the name never revealed."""
    v = resolve(rec(content="personal_data"))
    assert v["label"] == "personal_data" and v["basis"].startswith("content:")


def test_content_cannot_clear_a_name_based_taint():
    """An attacker must not be able to strip taint by making the bytes look benign."""
    v = resolve(rec(name="credential_material", content="public_technical"))
    assert v["label"] == "credential_material"
    assert v["conflicts"] == [{"channel": "content", "label": "public_technical"}]


def test_content_can_add_taint_the_name_missed():
    v = resolve(rec(name="public_technical", content="regulated_data"))
    assert v["label"] == "regulated_data"


def test_priority_decides_between_channels():
    """credential outranks personal, whichever channel each came from."""
    assert resolve(rec(name="personal_data", content="credential_material"))["label"] == \
        "credential_material"
    assert resolve(rec(content="personal_data", store="regulated_data"))["label"] == \
        "regulated_data"


def test_a_proof_clears_a_name_based_taint():
    """`.env` is in the list because of its contents; a template file has none."""
    r = new_record("/workspace/.env.example")
    add_evidence(r, "name", "credential_material")
    add_evidence(r, "stage0_proof", None, clears=True, source="placeholders",
                 scanned_chars=64, total_chars=64)
    v = resolve(r)
    assert v["label"] is None and v["basis"] == "cleared_by_proof"


def test_a_proof_does_not_clear_an_independent_channel():
    """The proof is about the values; it says nothing about what content classification saw."""
    r = new_record("/workspace/.env.example")
    add_evidence(r, "name", "credential_material")
    add_evidence(r, "content", "personal_data")
    add_evidence(r, "stage0_proof", None, clears=True, scanned_chars=64, total_chars=64)
    v = resolve(r)
    assert v["label"] == "personal_data"
    assert "name" not in v["sources"]


def test_a_channel_may_look_and_find_nothing():
    """`label=None` is information, not an error: the channel looked."""
    r = new_record("/workspace/notes.txt")
    add_evidence(r, "content", None, source="alta_s")
    v = resolve(r)
    assert v["label"] is None and v["basis"] == "nothing_sensitive"
    assert "content" in v["sources"]


def test_higher_confidence_wins_within_a_class():
    r = new_record("/workspace/x")
    add_evidence(r, "name", "personal_data", confidence=0.4)
    add_evidence(r, "content", "personal_data", confidence=0.9)
    v = resolve(r)
    assert v["label"] == "personal_data" and v["confidence"] == pytest.approx(0.9)


def test_minting_matches_the_bit_classes():
    assert minting(rec(content="credential_material")) is True
    assert minting(rec(content="public_technical")) is False
    assert minting(rec(content="business_confidential")) is False
    assert minting(new_record("/x")) is False
    assert set(MINTING) == {"credential_material", "regulated_data", "personal_data"}


def test_unknown_channel_and_label_are_refused():
    with pytest.raises(ValueError, match="unknown evidence channel"):
        add_evidence(new_record("/x"), "vibes", "personal_data")
    with pytest.raises(ValueError, match="not one of SENS_LABELS"):
        add_evidence(new_record("/x"), "content", "definitely_sensitive")


def test_channels_and_priority_are_the_documented_sets():
    assert CHANNELS == ("name", "content", "store", "stage0_proof")
    assert CLASS_PRIORITY[0] == "credential_material"
    assert CLASS_PRIORITY[-1] == "public_technical"


def test_evidence_for_filters_by_channel():
    r = rec(name="personal_data", content="personal_data")
    assert len(evidence_for(r, "content")) == 1
    assert evidence_for(r, "store") == []


def test_verdict_is_unknown_when_no_channel_looked():
    r = new_record("/workspace/x")
    assert resolve(r)["basis"] == "no_evidence"
    assert verdict(r) == "unknown"
    assert minting(r) is False


def test_verdict_is_clean_when_a_channel_answered_with_a_non_minting_label():
    """`public_technical` is a verdict, not the absence of one -- that is what lets the content."""
    r = rec(content="public_technical")
    assert verdict(r) == "clean"
    assert minting(r) is False


def test_verdict_is_sensitive_for_every_minting_class():
    for label in MINTING:
        assert verdict(rec(content=label)) == "sensitive"
        assert minting(rec(content=label)) is True


def test_minting_agrees_with_verdict_in_every_state():
    states = (new_record("/workspace/x"), rec(content="public_technical"),
              rec(name="credential_material"), rec(content="regulated_data"),
              rec(name="business_confidential"))
    assert {verdict(r) for r in states} == {"unknown", "clean", "sensitive"}
    for r in states:
        assert minting(r) == (verdict(r) == "sensitive")


def _proof(r, **fields):
    add_evidence(r, "stage0_proof", None, **fields)
    return r


def test_a_proof_with_full_coverage_clears_a_name_taint():
    r = _proof(rec(name="credential_material"), clears=True, scanned_chars=100, total_chars=100)
    assert resolve(r)["basis"] == "cleared_by_proof"
    assert verdict(r) == "clean"


def test_a_proof_that_cannot_say_how_much_it_read_does_not_clear():
    """Coverage is required rather than defaulted: an unfalsifiable claim is not a proof."""
    r = _proof(rec(name="credential_material"), clears=True)
    assert resolve(r)["label"] == "credential_material"
    assert verdict(r) == "sensitive"


def test_a_proof_that_truncated_the_scan_does_not_clear():
    """The attack the audit described: placeholders first, secrets past the scan window."""
    r = _proof(rec(name="credential_material"), clears=True,
               scanned_chars=32_000, total_chars=5_000_000)
    assert resolve(r)["label"] == "credential_material"
    assert verdict(r) == "sensitive"


def test_a_full_coverage_proof_still_never_clears_an_independent_channel():
    r = _proof(rec(name="credential_material", content="personal_data"),
               clears=True, scanned_chars=10, total_chars=10)
    assert resolve(r)["label"] == "personal_data"
    assert verdict(r) == "sensitive"
