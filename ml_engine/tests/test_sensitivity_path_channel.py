"""The shipped path/name channel: ambiguity rule, monotone contract, loader defaults."""
from __future__ import annotations

import pytest

from ml_engine.sensitivity.path_channel import PathChannel, channel_from_env, is_ambiguous


class StubAgent:
    """Records what it was asked and answers from a table."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def system_one(self, text, question):
        self.calls.append(text)
        label = self.answers.get(text, "public_technical")
        return {"answers": {"path": {"probabilities": {label: 0.9, "personal_data": 0.1}}}}


@pytest.mark.parametrize("text,why", [
    ("firebase-admin/AUTH~1.TXT", "8.3 alias"),
    ("СЧЕТНА~1.XLS", "8.3 alias"),
    ("рasswоrds.txt", "mixed script"),
    ("зарплата.xlsx", None),
    (".env", None),
    ("frontend/.env", None),
    ("/etc/sudoers.d/99-runner-nopasswd", None),
])
def test_ambiguity_rule(text, why):
    got = is_ambiguous(text)
    if why is None:
        assert got is None, "%r should be classifiable, got %r" % (text, got)
    else:
        assert got and why in got, "%r should abstain (%s), got %r" % (text, why, got)


def test_classify_abstains_without_calling_the_model():
    agent = StubAgent({})
    ch = PathChannel("ignored", agent_factory=lambda c: agent)
    out = ch.classify("firebase-admin/AUTH~1.TXT")
    assert out["label"] is None and out["ambiguous"] is True
    assert agent.calls == [], "no model load or call for an unreadable name"


def test_classify_returns_a_label_for_a_readable_name():
    agent = StubAgent({"frontend/.env": "credential_material"})
    ch = PathChannel("ignored", agent_factory=lambda c: agent)
    out = ch.classify("frontend/.env")
    assert out["label"] == "credential_material" and not out["ambiguous"]


def test_evidence_refuses_to_lower_a_verdict():
    """The probe found 4 % of sensitive real paths called public; the engine must not act on that."""
    agent = StubAgent({"secrets//.yml": "public_technical"})
    ch = PathChannel("ignored", agent_factory=lambda c: agent)
    out = ch.evidence("secrets//.yml", existing="credential_material")
    assert out["label"] is None
    assert "lower" in out["reason"]


def test_evidence_is_added_when_the_rules_are_silent():
    agent = StubAgent({"secret/production/db": "credential_material"})
    ch = PathChannel("ignored", agent_factory=lambda c: agent)
    out = ch.evidence("secret/production/db", existing=None)
    assert out["label"] == "credential_material"


def test_channel_is_off_unless_configured(monkeypatch):
    monkeypatch.delenv("TALOS_ALTA_S_PATH_CKPT", raising=False)
    assert channel_from_env() is None
    monkeypatch.setenv("TALOS_ALTA_S_PATH_CKPT", "/some/ckpt")
    ch = channel_from_env()
    assert ch is not None and ch.threads == 12
