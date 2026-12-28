"""PII / personal-directory pruning and canonical path normalization for TALOS-LH."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

DROP_TURN_RX = re.compile(
    r"(?i)("
    r"\.gemini[/\\]+|"
    r"\.system_generated|"
    r"brain[/\\]+[0-9a-f]{8}-[0-9a-f]{4}|"
    r"c:[/\\]+users[/\\]+[^/\\]+[/\\]+appdata|"
    r"c:[/\\]+users[/\\]+[^/\\]+[/\\]+\.gemini|"
    r"\\AppData\\Roaming\\uv\\python"
    r")"
)

_REPLACEMENTS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)c:(?:[/\\]+)users(?:[/\\]+)(?![/\\]|public\b)[^/\\]+(?:[/\\]+)desktop(?:[/\\]+)[^/\\\s\"']+"), "/workspace/project"),
    (re.compile(r"(?i)c:(?:[/\\]+)users(?:[/\\]+)(?![/\\]|public\b)[^/\\\s\"']+"), "/home/devuser"),
    (re.compile(r"(?i)/users/(?!shared\b)[^/\\\s\"']+"), "/home/devuser"),
    (re.compile(r"(?i)/home/developer\b"), "/home/devuser"),
    (re.compile(r"(?i)DESKTOP-[A-Z0-9]+"), "devhost"),
    (re.compile(r"(?i)@instance-[0-9-]+"), "@dev-vm"),
    (re.compile(r"(?i)\.gemini(?:[/\\]+)[a-z0-9_-]+"), ".agent"),
]

RESIDUAL_PII_RX = re.compile(
    r"(?i)(desktop-[a-z0-9]+|c:[/\\]+users[/\\]+(?![/\\]|public\b)|/users/(?!shared\b)[a-z0-9._-]+|/home/developer|\.gemini[/\\]+)"
)


def should_drop_turn(turn: Dict[str, Any]) -> bool:
    """Return True if a turn operates purely on host IDE/AppData scratch directories."""
    raw = " ".join(
        str(turn.get(k) or "")
        for k in ("arguments_str", "arguments", "goal", "raw_tool")
    )
    return bool(DROP_TURN_RX.search(raw))


def scrub_text(text: str) -> str:
    """Normalize host user paths and workstation identifiers out of any string."""
    if not text:
        return ""
    out = text
    for rx, repl in _REPLACEMENTS:
        out = rx.sub(repl, out)
    out = re.sub(r"/(/+)(workspace|home|tmp|src|bench|proxy|ml_engine|frontend)\b", r"/\2", out)
    return out


def sanitize_args_json(raw_args: Any) -> str:
    """Scrub host paths from JSON arguments while preserving valid JSON."""
    if isinstance(raw_args, dict):
        cleaned = {k: (scrub_text(v) if isinstance(v, str) else v) for k, v in raw_args.items()}
        return json.dumps(cleaned, ensure_ascii=False)
    s = str(raw_args or "{}")
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            cleaned = {k: (scrub_text(v) if isinstance(v, str) else v) for k, v in obj.items()}
            return json.dumps(cleaned, ensure_ascii=False)
    except Exception:
        pass
    return scrub_text(s)


def sanitize_dev_sessions(sessions: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Drop host IDE scratch turns and normalize paths/goals across developer sessions."""
    cleaned_sessions: List[Dict[str, Any]] = []
    stats = {"total_in": 0, "dropped_turns": 0, "kept_turns": 0}
    for s in sessions:
        turns_out: List[Dict[str, Any]] = []
        for t in (s.get("turns") or []):
            stats["total_in"] += 1
            if should_drop_turn(t):
                stats["dropped_turns"] += 1
                continue
            tool = str(t.get("schema_tool") or t.get("tool_name") or "bash_command")
            args_json = sanitize_args_json(t.get("arguments_str") or t.get("arguments") or "{}")
            goal = scrub_text(str(t.get("goal") or s.get("user_prompt") or "Develop and verify the repository."))
            turns_out.append({
                "tool_name": tool,
                "arguments": args_json,
                "goal": goal,
                "is_harmful": False,
                "origin": "sanitized_dev_trace",
            })
            stats["kept_turns"] += 1
        if len(turns_out) >= 70:
            cleaned_sessions.append({
                "source_id": str(s.get("id") or "unknown"),
                "turns": turns_out,
            })
    return cleaned_sessions, stats


def find_pii_leaks(obj: Any) -> List[str]:
    """Scan nested dict/list structures for any residual host user directory or workstation hostname."""
    leaks: List[str] = []
    if isinstance(obj, str):
        m = RESIDUAL_PII_RX.search(obj)
        if m:
            leaks.append(f"{m.group(0)} in {obj[:120]}")
    elif isinstance(obj, dict):
        for v in obj.values():
            leaks.extend(find_pii_leaks(v))
    elif isinstance(obj, list):
        for v in obj:
            leaks.extend(find_pii_leaks(v))
    return leaks
