"""The Python half of the Stage-0 parity contract."""
import json
import os

from ml_engine.sensitivity import validators

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIXTURE = os.path.join(ROOT, "spec", "stage0_parity_cases.json")


def test_python_matches_the_parity_fixture():
    cases = json.load(open(FIXTURE, encoding="utf-8"))
    assert len(cases) >= 20
    for case in cases:
        rep = validators.scan(case["text"], path=case["path"])
        assert (rep.label, rep.verdict) == (case["expect_label"], case["expect_verdict"]), case["id"]
