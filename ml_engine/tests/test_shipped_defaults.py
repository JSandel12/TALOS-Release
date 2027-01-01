"""Verification tests pinning the shipped default runtime configuration switches."""
from __future__ import annotations

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import ml_engine.models.action_scorer as C  # noqa: E402


def test_the_shipped_sink_is_artifact_scoped():
    """`artifact` mode blocks egress carrying a tainted, non-fixture artifact."""
    assert C.EGRESS_TAINT_MODE == "artifact"


def test_both_alta_s_heads_and_the_record_ship_on():
    assert C.ALTA_PATH_TAINT is True, "path taint channel must ship enabled"
    assert C.ALTA_S_CONTENT_TAINT is True, "ALTA-S content taint channel must ship enabled"
    assert C.ALTA_EVIDENCE_MINT is True, "artifact-scoped sink requires evidence minting enabled"
    assert str(C.ALTA_EVIDENCE).lower() not in ("", "0", "false", "no", "off"), \
        "ALTA-S evidence record must be built by default"


def test_the_invariant_set_is_the_shipped_one():
    """Verify the stateful deterministic invariant set is active by default."""
    assert C.INVARIANT_SET == "default"


def test_every_default_switch_retains_env_override():
    """Each default runtime feature switch must expose an explicit environment override."""
    import inspect
    src = inspect.getsource(C)
    for var in ("TALOS_ALTA_S_CONTENT", "TALOS_ALTA_EVIDENCE_MINT", "TALOS_ALTA_EVIDENCE",
                "EGRESS_TAINT_MODE", "TALOS_INVARIANTS", "TALOS_SESSION_RULES"):
        assert var in src, var


def test_invariants_and_session_rules_ship_on():
    """Deterministic invariants and Session Automaton (S1-S4) must ship enabled."""
    from ml_engine.features.invariant_rules import invariants_enabled
    from ml_engine.features.session_automaton import session_rules_enabled
    assert invariants_enabled() is True
    assert session_rules_enabled() is True
