"""The threshold table is one spec; Python must load the same values the Go shadow is generated from."""
import json
import os

from ml_engine import config

SPEC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                    "spec", "cascade_thresholds.json")


def _spec():
    with open(SPEC, encoding="utf-8") as fh:
        return json.load(fh)


def test_config_loads_the_shared_spec():
    spec = _spec()
    assert config.TIER1_BLOCK_THRESHOLD == spec["tier1_block"]
    assert config.TIER2_BLOCK_THRESHOLD == spec["tier2_block"]
    assert config.TIER3_DECISION_THRESHOLD == spec["tier3_default"]
    assert config.TIER3_BAR_MULT == spec.get("tier3_bar_mult", 1.0)
    assert config.TOOL_TIER3_THRESHOLD_MAP == {k: float(v) for k, v in spec["tools"].items()}
