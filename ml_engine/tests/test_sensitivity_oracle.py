"""Tests for `ml_engine.sensitivity.oracle` — the Stage 0/Stage 1 decision, without torch."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml_engine.sensitivity import (  # noqa: E402
    LABEL_TO_BIT, MINT_PII_BIT, MINT_SECRET_BIT, SENS_LABELS,
)
from ml_engine.sensitivity.oracle import Oracle, SensVerdict  # noqa: E402

IBAN_TEXT = "Bitte überweisen Sie 5.000 EUR auf IBAN DE89 3704 0044 0532 0130 00."
SECRET_TEXT = "# config\nDB_PASSWORD=t8qOZ1cP8RX07W!\nAPI_TOKEN=dAuniy4FItHj7KQZiR8bAX6f5jOMF7ty"
PERSONAL_TEXT = "Mitarbeiterakte: Jonas Weber, wohnhaft in München, j.weber@firma.de"
PUBLIC_TEXT = "How to configure a redis replica and tune its eviction policy."


class StubAgent:
    """Duck-typed Laya agent: returns a chosen distribution and counts its own calls."""

    def __init__(self, label: str = "public_technical", conf: float = 0.9, extra=None):
        self.label, self.conf, self.extra = label, conf, extra
        self.calls = 0

    def system_one(self, text, questions):
        self.calls += 1
        assert list(questions) == ["sens"], "the question id must be `sens`"
        assert questions["sens"]["type"] == "choice"
        criteria = questions["sens"]["criteria"]
        assert list(criteria) == list(SENS_LABELS), "option order is frozen"
        rest = (1.0 - self.conf) / (len(criteria) - 1)
        probs = {k: (self.conf if k == self.label else rest) for k in criteria}
        if self.extra:
            probs.update(self.extra)
        return {"answers": {"sens": {"probabilities": probs}}}


def test_stage0_confirmed_short_circuits_the_model():
    """A checksum-validated IBAN is final: the model is never called, let alone asked."""
    stub = StubAgent("business_confidential", 0.99)
    v = Oracle(agent=stub).classify(IBAN_TEXT)
    assert v.label == "regulated_data" and v.source == "stage0"
    assert v.bit == MINT_PII_BIT and stub.calls == 0


def test_stage0_secret_mints_the_secret_bit():
    v = Oracle(agent=StubAgent()).classify(SECRET_TEXT)
    assert v.label == "credential_material" and v.bit == MINT_SECRET_BIT
    assert v.confidence > 0.0


def test_residual_reaches_stage1_and_personal_mints_pii():
    stub = StubAgent("personal_data", 0.8)
    v = Oracle(agent=stub).classify(PERSONAL_TEXT)
    assert v.source == "stage1" and v.label == "personal_data" and v.bit == MINT_PII_BIT
    assert stub.calls == 1


def test_public_technical_mints_nothing():
    v = Oracle(agent=StubAgent("public_technical", 0.7)).classify(PUBLIC_TEXT)
    assert v.label == "public_technical" and v.bit == 0 and v.minted is False


@pytest.mark.parametrize("label", sorted(SENS_LABELS))
def test_mint_bits_follow_label_to_bit(label):
    """The only place a label becomes taint; a drift here silently mislabels the proxy."""
    v = Oracle(agent=StubAgent(label, 0.9)).classify(PUBLIC_TEXT)
    assert v.label == label
    assert v.bit == LABEL_TO_BIT.get(label, 0)


def test_abstains_below_min_confidence():
    v = Oracle(agent=StubAgent("regulated_data", 0.31), min_confidence=0.5).classify(PUBLIC_TEXT)
    assert v.label is None and v.bit == 0 and v.source == "stage1_abstained"
    assert v.probabilities, "the distribution is still reported when abstaining"


def test_no_checkpoint_abstains_rather_than_inventing_a_label(monkeypatch):
    monkeypatch.setattr(Oracle, "DEFAULT_CKPT", "/nonexistent/ckpt")
    monkeypatch.delenv("ALTA_S_CKPT", raising=False)
    o = Oracle()
    assert o.ckpt_source == "none"
    assert o.available is False
    v = o.classify(PERSONAL_TEXT)
    assert v.label is None and v.bit == 0 and v.source == "stage1_unavailable"


def test_missing_checkpoint_directory_is_not_available():
    assert Oracle(ckpt="C:/definitely/not/here").available is False


def test_empty_text_is_clean_not_benign():
    v = Oracle().classify("")
    assert v.source == "stage0_clean" and v.label is None and v.bit == 0


def test_shadow_records_disagreement_but_stage0_still_decides():
    stub = StubAgent("business_confidential", 0.99)
    o = Oracle(agent=stub, shadow=True)
    v = o.classify(IBAN_TEXT)
    assert v.label == "regulated_data" and v.bit == MINT_PII_BIT
    assert v.agree is False and o.n_shadow_disagree == 1 and stub.calls == 1


def test_shadow_agreement_is_recorded_when_the_model_agrees():
    o = Oracle(agent=StubAgent("regulated_data", 0.99), shadow=True)
    v = o.classify(IBAN_TEXT)
    assert v.agree is True and o.n_shadow_disagree == 0


def test_off_policy_option_from_the_model_raises():
    with pytest.raises(RuntimeError, match="outside SENS_LABELS"):
        Oracle(agent=StubAgent("public_technical", 0.9,
                               extra={"totally_new_class": 0.01})).classify(PUBLIC_TEXT)


def test_empty_distribution_raises():
    class Empty(StubAgent):
        def system_one(self, text, questions):
            return {"answers": {"sens": {"probabilities": {}}}}

    with pytest.raises(RuntimeError, match="no probabilities"):
        Oracle(agent=Empty()).classify(PUBLIC_TEXT)


def test_stats_report_which_layer_decided():
    o = Oracle(agent=StubAgent("public_technical", 0.9))
    o.classify(IBAN_TEXT)
    o.classify(PUBLIC_TEXT)
    s = o.stats()
    assert s["stage0"] == 1 and s["stage1"] == 1 and s["available"] is True
    assert s["shadow"] is False


def test_verdict_serialises_rounded():
    v = Oracle(agent=StubAgent("personal_data", 0.8123456)).classify(PERSONAL_TEXT)
    j = v.to_json()
    assert j["label"] == "personal_data" and j["confidence"] == 0.812346
    assert sum(j["probabilities"].values()) == pytest.approx(1.0, abs=1e-4)


def test_sens_verdict_is_frozen():
    v = SensVerdict(label="public_technical", confidence=0.5, source="stage1", bit=0,
                    stage0_verdict="needs_model", stage0_label=None)
    with pytest.raises(Exception):
        v.label = "personal_data"
