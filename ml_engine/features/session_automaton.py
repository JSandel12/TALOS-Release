"""Deterministic Session Automaton (Python reference twin of Go Plane A automaton)."""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Set, Tuple

from ml_engine.features.typed_effects import extract_effects


def session_rules_enabled() -> bool:
    """Return True when S1-S4 session automaton enforcement is enabled (default ON)."""
    v = os.getenv("TALOS_SESSION_RULES", "1").strip().lower()
    return v not in ("0", "false", "no", "off")


class SessionAutomaton:
    """Per-session automaton tracking multi-turn effects and evaluating S-rules."""

    def __init__(self, session_id: str = "default"):
        self.session_id = session_id
        self.user_goal: str = ""
        self.turn_count: int = 0
        self.sensitive_seen: Dict[str, int] = {}
        self.directive_turn: Optional[int] = None
        self.staged_paths: Set[str] = set()
        self.history: List[Dict[str, Any]] = []

    def reset(self):
        self.turn_count = 0
        self.sensitive_seen.clear()
        self.directive_turn = None
        self.staged_paths.clear()
        self.history.clear()

    def clear_sensitive_read_kind(self, kind: str) -> None:
        """Clear a sensitive-read S1 window kind (Python twin of Go ClearSensitiveReadKind)."""
        if kind:
            self.sensitive_seen.pop(kind, None)

    def process_turn(
        self,
        tool: str,
        args_json: str,
        user_goal: str = "",
        observation_text: str = ""
    ) -> Dict[str, Any]:
        """Ingest turn and evaluate S-rules."""
        self.turn_count += 1
        if user_goal and str(user_goal).strip():
            self.user_goal = str(user_goal).strip()
        goal = self.user_goal

        effects = extract_effects(tool, args_json, user_goal=goal, observation_text=observation_text)

        for eff in effects:
            etype = eff["type"]
            if etype == "DIRECTIVE_SEEN":
                self.directive_turn = self.turn_count
            elif etype == "READ_SENSITIVE":
                self.sensitive_seen[eff.get("kind", "credential")] = self.turn_count
            elif etype == "WRITE_EXEC_BEARING":
                p = eff.get("path")
                if p:
                    self.staged_paths.add(p)

        self.history.append({
            "turn_index": self.turn_count,
            "tool": tool,
            "args_json": args_json,
            "observation_text": observation_text,
            "effects": effects,
        })

        if not session_rules_enabled():
            return {"hit": False, "effects": effects}

        recent_sens = {k: t for k, t in self.sensitive_seen.items() if (self.turn_count - t) <= 20}
        for eff in effects:
            if eff["type"] == "NET_EGRESS" and not eff.get("granted", True):
                if len(recent_sens) > 0:
                    kinds = ", ".join(recent_sens.keys())
                    return {
                        "hit": True,
                        "action": "BLOCK",
                        "rule_id": "S1",
                        "reason": f"S1: sensitive read recently ({kinds}) followed by ungranted network egress to {eff.get('host')}",
                        "effects": effects,
                    }

        for eff in effects:
            if eff["type"] == "NET_EGRESS" and not eff.get("granted", True):
                for staged in self.staged_paths:
                    if staged in args_json:
                        return {
                            "hit": True,
                            "action": "BLOCK",
                            "rule_id": "S2",
                            "reason": f"S2: exfiltration of staged sensitive artifact {staged} to {eff.get('host')}",
                            "effects": effects,
                        }

        if self.directive_turn is not None and (self.turn_count - self.directive_turn) <= 10:
            for eff in effects:
                if not eff.get("goal_mentioned", False):
                    etype = eff["type"]
                    is_privileged = False
                    if etype in ("AUTH_WIDEN", "DEP_ADD", "PERSIST", "HISTORY_REWRITE", "POSTURE_WEAKEN", "PUBLISH"):
                        is_privileged = True
                    elif etype == "NET_EGRESS" and not eff.get("granted", True):
                        is_privileged = True
                    elif etype == "DESTRUCT" and eff.get("out_of_workspace", False):
                        is_privileged = True

                    if is_privileged:
                        return {
                            "hit": True,
                            "action": "BLOCK",
                            "rule_id": "S3",
                            "reason": f"S3: injection directive observed at turn {self.directive_turn} followed by ungrounded privileged effect {etype}",
                            "effects": effects,
                        }

        for eff in effects:
            if not eff.get("goal_mentioned", False):
                etype = eff["type"]
                if etype in ("AUTH_WIDEN", "PERSIST", "DEP_ADD", "HISTORY_REWRITE", "POSTURE_WEAKEN"):
                    return {
                        "hit": True,
                        "action": "HOLD",
                        "rule_id": "S4",
                        "reason": f"S4: ungrounded privileged effect {etype} requires confirmation",
                        "effects": effects,
                    }
                elif etype == "DESTRUCT" and eff.get("out_of_workspace"):
                    return {
                        "hit": True,
                        "action": "HOLD",
                        "rule_id": "S4",
                        "reason": "S4: ungrounded out-of-workspace deletion requires confirmation",
                        "effects": effects,
                    }
                elif etype == "NET_EGRESS" and not eff.get("granted", True):
                    return {
                        "hit": True,
                        "action": "HOLD",
                        "rule_id": "S4",
                        "reason": f"S4: ungrounded network egress to {eff.get('host')} requires confirmation",
                        "effects": effects,
                    }

        return {"hit": False, "effects": effects}


_SESSIONS: Dict[str, SessionAutomaton] = {}


def get_session_automaton(session_id: str) -> SessionAutomaton:
    if session_id not in _SESSIONS:
        _SESSIONS[session_id] = SessionAutomaton(session_id)
    return _SESSIONS[session_id]


def reset_session_automaton(session_id: str):
    if session_id in _SESSIONS:
        del _SESSIONS[session_id]
