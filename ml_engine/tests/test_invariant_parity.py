#!/usr/bin/env python3
"""Test deterministic invariant parity against spec/invariant_parity_cases.json."""
from __future__ import annotations

import json
import os
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SPEC_PATH = os.path.join(ROOT, "spec", "invariant_parity_cases.json")

os.environ["TALOS_INVARIANTS"] = "1"
from ml_engine.features.invariant_rules import InvariantSet


def test_invariant_python_parity():
    assert os.path.exists(SPEC_PATH), f"Missing {SPEC_PATH}"
    with open(SPEC_PATH, "r", encoding="utf-8") as f:
        cases = json.load(f)

    engine = InvariantSet(enabled=True)
    for c in cases:
        case_id = c["id"]
        tool = c["tool"]
        args = c["args"]
        expected_hit = c["expected_hit"]
        expected_reason = c["expected_reason_substr"]

        hit, reason = engine.process(tool, args)
        assert bool(hit) == expected_hit, (
            f"Case {case_id} failed: expected hit={expected_hit}, got hit={hit} (reason={reason})"
        )
        if expected_hit and expected_reason:
            assert expected_reason.lower() in reason.lower(), (
                f"Case {case_id} failed: expected reason containing '{expected_reason}', got '{reason}'"
            )
