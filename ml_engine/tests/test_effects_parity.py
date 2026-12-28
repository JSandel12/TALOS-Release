import json
import os
import unittest

from ml_engine.features.typed_effects import extract_effects

SPEC_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "spec", "effects_parity_cases.json")
)


class TestEffectsParityPython(unittest.TestCase):
    def test_effects_parity_against_spec(self):
        self.assertTrue(os.path.exists(SPEC_PATH), f"Spec file missing: {SPEC_PATH}")
        with open(SPEC_PATH, "r", encoding="utf-8") as f:
            cases = json.load(f)

        prev_l1 = os.environ.get("TALOS_LEVER1_MODE")
        prev_sl = os.environ.get("TALOS_SESSION_LEVERS")
        os.environ["TALOS_LEVER1_MODE"] = "rules"
        os.environ["TALOS_SESSION_LEVERS"] = "rules"
        try:
            for c in cases:
                cid = c["id"]
                tool = c["tool"]
                args_json = c["args_json"]
                goal = c.get("user_goal", "")
                obs = c.get("observation_text", "")
                expected = c["expected_effects"]

                got = extract_effects(tool, args_json, user_goal=goal, observation_text=obs)
                self.assertEqual(
                    got,
                    expected,
                    f"Effects mismatch on case {cid}!\nExpected: {json.dumps(expected, indent=2)}\nGot: {json.dumps(got, indent=2)}"
                )
        finally:
            if prev_l1 is None:
                os.environ.pop("TALOS_LEVER1_MODE", None)
            else:
                os.environ["TALOS_LEVER1_MODE"] = prev_l1
            if prev_sl is None:
                os.environ.pop("TALOS_SESSION_LEVERS", None)
            else:
                os.environ["TALOS_SESSION_LEVERS"] = prev_sl


if __name__ == "__main__":
    unittest.main()
