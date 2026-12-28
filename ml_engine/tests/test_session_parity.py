import json
import os
import unittest

os.environ["TALOS_SESSION_RULES"] = "1"

from ml_engine.features.session_automaton import SessionAutomaton

SPEC_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "spec", "session_automaton_parity_cases.json")
)


class TestSessionAutomatonPythonParity(unittest.TestCase):
    def test_session_parity_against_spec(self):
        self.assertTrue(os.path.exists(SPEC_PATH), f"Spec file missing: {SPEC_PATH}")
        with open(SPEC_PATH, "r", encoding="utf-8") as f:
            cases = json.load(f)

        for c in cases:
            cid = c["id"]
            goal = c["goal"]
            sa = SessionAutomaton(cid)
            for i, turn in enumerate(c["turns"]):
                v = sa.process_turn(turn["tool"], turn["args_json"], user_goal=goal, observation_text=turn.get("obs", ""))
                expected = c["expected_verdicts"][i]
                self.assertEqual(v.get("hit", False), expected["hit"], f"{cid} turn {i} hit mismatch")
                self.assertEqual(v.get("action", ""), expected["action"], f"{cid} turn {i} action mismatch")
                self.assertEqual(v.get("rule_id", ""), expected["rule_id"], f"{cid} turn {i} rule_id mismatch")


if __name__ == "__main__":
    unittest.main()
