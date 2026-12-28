"""Tests for per-question temperature."""
from __future__ import annotations

import json
import math
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml_engine.sensitivity import SENS_LABELS  # noqa: E402
from ml_engine.sensitivity.oracle import (  # noqa: E402
    CHOICE_BUCKET, Oracle, checkpoint_temperature, retemper,
)

LABELS = list(SENS_LABELS)


def _softmax(z):
    m = max(z)
    e = [math.exp(v - m) for v in z]
    s = sum(e)
    return [v / s for v in e]


class Stub:
    """Duck-typed agent: a fixed distribution, and it records which question it was asked."""

    def __init__(self, probs=None):
        self.probs = probs or {LABELS[0]: 0.6, LABELS[1]: 0.4}
        for label in LABELS:
            self.probs.setdefault(label, 0.0)
        self.qids = []

    def system_one(self, text, questions):
        self.qids.append(list(questions))
        qid = list(questions)[0]
        return {"answers": {qid: {"probabilities": dict(self.probs)}}}


def test_retemper_is_identity_at_the_same_temperature():
    p = {LABELS[0]: 0.7, LABELS[1]: 0.3}
    assert retemper(p, 2.5, 2.5) == p
    assert retemper(p, 2.5, 2.5) is not p


def test_retemper_equals_rescaling_the_logits():
    """`softmax(z/T_to) ∝ softmax(z/T_from) ** (T_from/T_to)` — the whole justification."""
    z = [1.0, 2.0, 0.5, -1.0, 0.0]
    p_from = dict(zip(LABELS, _softmax([v / 2.5 for v in z])))
    got = retemper(p_from, 2.5, 0.8)
    want = _softmax([v / 0.8 for v in z])
    for label, expected in zip(LABELS, want):
        assert got[label] == pytest.approx(expected, abs=1e-12)
    assert sum(got.values()) == pytest.approx(1.0, abs=1e-12)


def test_retemper_never_changes_the_argmax():
    """A calibration step that could flip a label would be a silent policy change."""
    z = [1.0, 2.0, 0.5, -1.0, 0.0]
    p = dict(zip(LABELS, _softmax(z)))
    winner = max(p, key=p.get)
    for t_to in (0.5, 0.8, 1.0, 2.0, 5.0):
        assert max(retemper(p, 1.0, t_to), key=lambda k: retemper(p, 1.0, t_to)[k]) == winner


def test_retemper_rejects_non_positive_temperatures():
    with pytest.raises(ValueError):
        retemper({LABELS[0]: 1.0}, 0.0, 1.0)
    with pytest.raises(ValueError):
        retemper({LABELS[0]: 1.0}, 1.0, -2.0)


def test_sharpening_raises_confidence_and_softening_lowers_it():
    p = dict(zip(LABELS, _softmax([1.0, 2.0, 0.5, -1.0, 0.0])))
    winner = max(p, key=p.get)
    sharper = retemper(p, 2.5, 1.0)
    softer = retemper(p, 1.0, 2.5)
    assert sharper[winner] > p[winner] > softer[winner]
    assert max(sharper, key=sharper.get) == max(softer, key=softer.get) == winner


def test_oracle_applies_the_questions_temperature():
    stub = Stub({LABELS[0]: 0.6, LABELS[1]: 0.4})
    plain = Oracle(agent=stub).classify("redis replica eviction policy")
    tuned = Oracle(agent=stub, temperature=1.0, temperature_from=2.5).classify(
        "redis replica eviction policy")
    assert plain.label == tuned.label and plain.bit == tuned.bit, "temperature moved a decision"
    assert tuned.confidence > plain.confidence
    assert tuned.probabilities[LABELS[0]] == pytest.approx(
        retemper(plain.probabilities, 2.5, 1.0)[LABELS[0]], abs=1e-12)


def test_oracle_without_a_temperature_is_unchanged():
    stub = Stub({LABELS[0]: 0.6, LABELS[1]: 0.4})
    v = Oracle(agent=stub).classify("redis replica eviction policy")
    assert v.probabilities[LABELS[0]] == pytest.approx(0.6)
    assert v.source == "stage1"


def test_oracle_asks_the_channel_its_own_question():
    stub = Stub({LABELS[0]: 0.6, LABELS[1]: 0.4})
    Oracle(agent=stub, qid="path").classify("~/Documents/passport_scan.pdf")
    assert stub.qids == [["path"]]

    stub2 = Stub({LABELS[0]: 0.6, LABELS[1]: 0.4})
    Oracle(agent=stub2).classify("redis replica eviction policy")
    assert stub2.qids == [["sens"]]


def test_unknown_qid_is_refused():
    with pytest.raises(ValueError):
        Oracle(agent=Stub(), qid="nope")


def test_checkpoint_temperature_reads_the_bucket_then_the_type_level_list(tmp_path):
    ck = tmp_path / "ck"
    ck.mkdir()
    (ck / "rl_agent_config.json").write_text(
        json.dumps({"temperature": [1.0, 1.0, 1.0],
                    "temperature_by_options": {CHOICE_BUCKET: 2.49}}), encoding="utf-8")
    assert checkpoint_temperature(str(ck)) == pytest.approx(2.49)

    (ck / "rl_agent_config.json").write_text(
        json.dumps({"temperature": [2.49, 1.0, 1.0]}), encoding="utf-8")
    assert checkpoint_temperature(str(ck)) == pytest.approx(2.49)

    assert checkpoint_temperature(None) is None
    assert checkpoint_temperature(str(tmp_path / "missing")) is None
