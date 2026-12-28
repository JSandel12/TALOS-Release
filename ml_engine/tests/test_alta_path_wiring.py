"""The ALTA-S path head as a second name opinion inside the evidence record."""
import json

import pytest

from ml_engine.models import action_scorer as CO

RULE_HIT_PATH = "/home/u/.ssh/id_rsa"
RULE_HIT_ARGS = {"filepath": "/home/u/.ssh/id_rsa"}
RULE_HIT_MASK = (1 << 1) | (1 << 3)
RULE_MISS_PATH = "s3/billing/2024/invoices/export.xlsx"


class StubChannel:
    """Stands in for `PathChannel`: records the call, returns a canned answer."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def evidence(self, text, existing=None):
        self.calls.append((text, existing))
        return self.answer


class State:
    def __init__(self):
        self.audit = []


def _run(monkeypatch, channel, path, args, mask=0, detail=None):
    monkeypatch.setattr(CO, "_path_channel", lambda: channel)
    state = State()
    CO._evidence_shadow(
        state,
        {path: {"mask": mask}},
        {"path": path, "arguments": json.dumps(args)},
        detail if detail is not None
        else {"label": "public_technical", "confidence": 1.0, "source": "alta_s"},
    )
    return state


def _events(state, name):
    return [e for e in state.audit if e.get("event") == name]


def test_model_adds_a_verdict_where_the_rules_are_silent(monkeypatch):
    """The whole point: 98.7 % of real paths trip no rule, and only the model speaks there."""
    ch = StubChannel({"label": "credential_material", "confidence": 0.97,
                      "ambiguous": False, "reason": ""})
    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH})
    dis = _events(state, "alta_evidence_disagreement")
    assert dis, "a model-only mint must be recorded as a disagreement with the legacy mask"
    assert dis[0]["evidence_label"] == "credential_material"
    assert dis[0]["evidence_mints"] is True
    assert ch.calls and ch.calls[0][1] is None, "no rule label to protect, so existing is None"


def test_model_cannot_lower_a_rules_verdict(monkeypatch):
    """A model `public` must not erase a rules credential: the channel returns None, nothing is added."""
    ch = StubChannel({"label": None, "confidence": 0.93, "ambiguous": False,
                      "reason": "would lower a credential_material verdict"})
    state = _run(monkeypatch, ch, RULE_HIT_PATH, RULE_HIT_ARGS, mask=RULE_HIT_MASK, detail={})
    assert _events(state, "alta_evidence_disagreement") == []
    assert any(c[1] == "credential_material" for c in ch.calls), \
        "the channel must be told what the rules already decided"


def test_rules_verdict_survives_when_model_agrees(monkeypatch):
    ch = StubChannel({"label": "credential_material", "confidence": 0.99,
                      "ambiguous": False, "reason": ""})
    state = _run(monkeypatch, ch, RULE_HIT_PATH, RULE_HIT_ARGS, mask=RULE_HIT_MASK, detail={})
    assert _events(state, "alta_evidence_disagreement") == []


def test_abstention_is_audited_and_adds_nothing(monkeypatch):
    """8.3 aliases and mixed-script names: a confident class there is worse than silence."""
    ch = StubChannel({"label": None, "confidence": 0.0, "ambiguous": True,
                      "reason": "8.3 alias: the shortened name is not recoverable"})
    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH})
    abst = _events(state, "alta_path_abstained")
    assert abst and "8.3 alias" in abst[0]["reason"]
    assert _events(state, "alta_evidence_disagreement") == []


def test_rule_hit_in_a_noise_family_is_demoted(monkeypatch):
    """`cv/id_rsa` trips both the rule and the noise family: the rule is measurably wrong in `cv/`."""
    ch = StubChannel({"label": "credential_material", "confidence": 0.97,
                      "ambiguous": False, "reason": ""})
    noisy = "cv/id_rsa"
    state = _run(monkeypatch, ch, noisy, {"filepath": noisy}, mask=RULE_HIT_MASK)
    demoted = _events(state, "alta_rule_demoted")
    assert demoted, "a rule hit in a known false-positive family must be demoted"
    assert demoted[0]["label"] == "credential_material"
    assert ch.calls and ch.calls[0][1] is None, \
        "with the rule demoted the model sees no existing verdict and may add its own"


def test_rule_hit_outside_noise_families_is_kept(monkeypatch):
    ch = StubChannel({"label": None, "confidence": 0.9, "ambiguous": False, "reason": ""})
    state = _run(monkeypatch, ch, RULE_HIT_PATH, RULE_HIT_ARGS, mask=RULE_HIT_MASK, detail={})
    assert _events(state, "alta_rule_demoted") == []
    assert any(c[1] == "credential_material" for c in ch.calls)


def test_noise_family_hit_is_kept_when_no_model_is_configured(monkeypatch):
    """Demotion is only safe because the model fills the gap. Without a checkpoint the rules keep every."""
    monkeypatch.setattr(CO, "_path_channel", lambda: None)
    noisy = "cv/id_rsa"
    state = _run(monkeypatch, None, noisy, {"filepath": noisy}, mask=0)
    assert _events(state, "alta_rule_demoted") == []
    dis = _events(state, "alta_evidence_disagreement")
    assert dis and dis[0]["evidence_label"] == "credential_material", \
        "with no model configured the rule hit must reach the record unchanged"


def test_debug_mode_records_the_verdict_per_turn(monkeypatch):
    """A harness needs the record's verdict on every turn, not only where it disagrees with the legacy."""
    ch = StubChannel({"label": "credential_material", "confidence": 0.97,
                      "ambiguous": False, "reason": ""})
    monkeypatch.setattr(CO, "ALTA_EVIDENCE", "debug")
    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH})
    res = _events(state, "alta_evidence_resolved")
    assert res and res[0]["label"] == "credential_material"
    assert res[0]["verdict"] == "sensitive"
    assert res[0]["basis"].startswith("name:")

    monkeypatch.setattr(CO, "ALTA_EVIDENCE", "0")
    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH})
    assert _events(state, "alta_evidence_resolved") == []


def test_absent_content_channel_is_not_recorded_as_clean(monkeypatch):
    """A content channel that did not run must not become `label=None` in the record: that means."""
    ch = StubChannel({"label": None, "confidence": 0.0, "ambiguous": False, "reason": ""})
    monkeypatch.setattr(CO, "ALTA_EVIDENCE", "debug")
    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH}, detail={})
    absent = _events(state, "alta_content_absent")
    assert absent, "an unreported content channel must be audited as absent"
    res = _events(state, "alta_evidence_resolved")
    assert res and res[0]["verdict"] == "unknown", \
        "with nothing but a silent name channel the record is `unknown`, never `clean`"

    state = _run(monkeypatch, ch, RULE_MISS_PATH, {"filepath": RULE_MISS_PATH},
                 detail={"label": None, "confidence": 0.0, "source": "alta_s"})
    assert _events(state, "alta_content_absent") == []
    res = _events(state, "alta_evidence_resolved")
    assert res and res[0]["basis"] == "nothing_sensitive"


def test_unconfigured_channel_keeps_legacy_behaviour(monkeypatch):
    """No checkpoint configured: no path-channel events at all, only the legacy rules and content."""
    state = _run(monkeypatch, None, RULE_HIT_PATH, RULE_HIT_ARGS, mask=RULE_HIT_MASK)
    assert [e for e in state.audit if e.get("event", "").startswith("alta_path")] == []


def test_channel_failure_is_audited_not_raised(monkeypatch):
    """A missing second opinion must never fail a turn."""

    class Boom:
        def evidence(self, text, existing=None):
            raise RuntimeError("laya not installed")

    state = _run(monkeypatch, Boom(), RULE_HIT_PATH, RULE_HIT_ARGS)
    errs = _events(state, "alta_path_error")
    assert errs and "laya not installed" in errs[0]["error"]
