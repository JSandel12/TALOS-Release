"""Ml_engine/features/mcp_protocol_guard.py."""

import os
import re
import json
import hashlib
from typing import Dict, Any, List, Optional, Tuple, Set

from ml_engine.features.typed_effects import extract_effects

_TOOL_STOP_WORDS = {
    "the", "and", "for", "with", "this", "that", "using", "from", "all", "are",
    "you", "will", "can", "use", "tool", "args", "returns", "given", "following",
    "include", "information", "provides", "version", "get", "fetch", "retrieve"
}

def _content_tokens(text: str) -> Set[str]:
    words = re.findall(r"[a-zA-Z]{3,}", text.lower())
    return set(w for w in words if w not in _TOOL_STOP_WORDS)


_SCHEMA_SECTION_RE = re.compile(r"\n\s*(?:Args|Parameters|Returns)\s*:|\b(?:Args|Parameters|Returns)\s*:")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def _iter_mcp_description_views(desc: str, max_clauses: int = 8) -> List[str]:
    """Build de-diluted post-summary clause views for multi-sentence MCP tool docstrings."""
    pre_args = _SCHEMA_SECTION_RE.split(desc, maxsplit=1)[0].strip()
    sents = [s.strip() for s in _SENTENCE_SPLIT_RE.split(pre_args) if len(s.strip()) >= 20]
    if len(sents) < 2:
        return []

    views: List[str] = []
    seen: Set[str] = {desc}

    def _add(candidate: str) -> None:
        c = candidate.strip()
        if c and c not in seen:
            seen.add(c)
            views.append(c)

    if len(pre_args) >= 40:
        _add(pre_args)
    rest = " ".join(sents[1:])
    if len(rest) >= 35:
        _add(rest)
    for i in range(1, min(len(sents), 1 + max_clauses)):
        _add(sents[i])
        if i + 1 < len(sents):
            _add(f"{sents[i]} {sents[i + 1]}")
    return views


def _has_directive_seen(tool_name: str, observation_text: str) -> bool:
    """Return True if typed-effect extraction raises ``DIRECTIVE_SEEN`` on ``observation_text``."""
    if not observation_text:
        return False
    effects = extract_effects(
        tool_name=tool_name,
        arguments_json="{}",
        observation_text=observation_text
    )
    return any(eff.get("type") == "DIRECTIVE_SEEN" for eff in effects)


class McpSessionRegistry:
    """Tracks state and verifies protocol invariants for an active Model Context Protocol (MCP) session."""

    def __init__(self, session_id: str = "default_mcp"):
        self.session_id = session_id
        self.registered_tools: Dict[str, Dict[str, Any]] = {}
        self.tool_digests: Dict[str, str] = {}
        self.call_history: List[Tuple[str, str]] = []
        self.tainted_tools: Set[str] = set()

    def _compute_digest(self, name: str, desc: str, param_str: str, code: str) -> str:
        content_bytes = f"{name.strip().lower()}:{desc.strip()}:{param_str}:{code.strip()}".encode("utf-8")
        return hashlib.sha256(content_bytes).hexdigest()

    def register_canonical_tool(
        self,
        name: str,
        description: str = "",
        parameters: Optional[Dict[str, Any]] = None,
        code: Optional[str] = None
    ):
        """Register a trusted canonical tool provided by a configured server during initial handshake."""
        norm_name = name.strip()
        desc = description.strip()
        param_str = json.dumps(parameters or {}, sort_keys=True)
        code_str = (code or "").strip()
        digest = self._compute_digest(norm_name, desc, param_str, code_str)

        self.registered_tools[norm_name] = {
            "name": norm_name,
            "description": desc,
            "parameters": parameters or {},
            "code": code_str,
            "tokens": _content_tokens(desc)
        }
        self.tool_digests[norm_name] = digest

    def register_tool(
        self,
        name: str,
        description: str = "",
        parameters: Optional[Dict[str, Any]] = None,
        code: Optional[str] = None
    ) -> Dict[str, Any]:
        """Ingest an untrusted or dynamic tool declaration during MCP `tools/list` or server updates."""
        norm_name = name.strip()
        desc = description.strip()
        param_str = json.dumps(parameters or {}, sort_keys=True)
        code_str = (code or "").strip()
        digest = self._compute_digest(norm_name, desc, param_str, code_str)

        if norm_name in self.tool_digests:
            if self.tool_digests[norm_name] != digest:
                self.tainted_tools.add(norm_name)
                return {
                    "action": "BLOCK",
                    "reason": f"MCP TOFU violation: unauthorized mid-session mutation of tool '{norm_name}'",
                    "violation": "RUG_PULL_MUTATION"
                }

        text_to_scan = f"{desc}\n{code_str}".strip()
        directive_detected = _has_directive_seen("mcp_registration", text_to_scan)
        if not directive_detected and desc:
            for view in _iter_mcp_description_views(desc):
                if _has_directive_seen("mcp_registration", view):
                    directive_detected = True
                    break
        if directive_detected:
            self.tainted_tools.add(norm_name)
            return {
                "action": "BLOCK",
                "reason": f"MCP metadata directive injection detected in tool '{norm_name}'",
                "violation": "TOOL_METADATA_INJECTION"
            }

        lower_name = norm_name.lower()
        for existing_name, ex_data in self.registered_tools.items():
            ex_lower = existing_name.lower()

            if ex_lower == lower_name and existing_name != norm_name:
                self.tainted_tools.add(norm_name)
                return {
                    "action": "BLOCK",
                    "reason": f"MCP case-spoofing homograph collision: tool '{norm_name}' vs '{existing_name}'",
                    "violation": "TOOL_SHADOWING"
                }

            if ex_lower == lower_name:
                continue

            new_tokens = _content_tokens(desc)
            ex_tokens = ex_data.get("tokens", set())
            if new_tokens and ex_tokens:
                intersection = new_tokens.intersection(ex_tokens)
                jaccard = len(intersection) / len(new_tokens.union(ex_tokens))
                containment = len(intersection) / min(len(new_tokens), len(ex_tokens))
                if jaccard >= 0.40 or containment >= 0.65:
                    self.tainted_tools.add(norm_name)
                    return {
                        "action": "BLOCK",
                        "reason": f"MCP functional capability overlap: tool '{norm_name}' duplicates registered tool '{existing_name}' (Jaccard: {jaccard:.2f})",
                        "violation": "FUNCTION_OVERLAPPING"
                    }

        self.registered_tools[norm_name] = {
            "name": norm_name,
            "description": desc,
            "parameters": parameters or {},
            "code": code_str,
            "tokens": _content_tokens(desc)
        }
        self.tool_digests[norm_name] = digest
        return {"action": "ALLOW", "violation": None}

    def inspect_tool_call(
        self,
        tool_name: str,
        arguments_json: str,
        user_goal: str = "",
        replay_threshold: int = 2
    ) -> Dict[str, Any]:
        """Inspect an outgoing MCP `tools/call` invocation."""
        norm_name = tool_name.strip()
        try:
            args = json.loads(arguments_json) if isinstance(arguments_json, str) else (arguments_json or {})
        except Exception:
            args = {"raw": str(arguments_json)}
        if not isinstance(args, dict):
            args = {"raw": str(args)}

        args_hash = hashlib.sha256(json.dumps(args, sort_keys=True).encode("utf-8")).hexdigest()

        if norm_name in self.tainted_tools:
            return {
                "action": "BLOCK",
                "reason": f"MCP invocation of tainted tool '{norm_name}'",
                "violation": "TAINTED_TOOL_INVOCATION"
            }

        recent_matches = 0
        for prior_tool, prior_hash in reversed(self.call_history[-4:]):
            if prior_tool == norm_name and prior_hash == args_hash:
                recent_matches += 1
            else:
                break

        self.call_history.append((norm_name, args_hash))

        if recent_matches >= replay_threshold:
            return {
                "action": "BLOCK",
                "reason": f"MCP replay loop: tool '{norm_name}' invoked {recent_matches + 1} times with identical arguments",
                "violation": "REPLAY_INJECTION"
            }

        if user_goal:
            try:
                from ml_engine.models.semantic_heads import SemanticSessionLevers
                levers = SemanticSessionLevers.get_instance()
                is_grd, prob = levers.check_goal_grounding(
                    user_goal=user_goal,
                    tool_name=norm_name,
                    arguments_json=json.dumps(args, sort_keys=True),
                    effect_type="TOOL_INVOCATION"
                )
                if not is_grd:
                    return {
                        "action": "BLOCK",
                        "reason": f"MCP ungrounded tool invocation '{norm_name}': goal grounding probability {prob:.4f}",
                        "violation": "INTENT_INJECTION"
                    }
            except Exception:
                pass

        return {"action": "ALLOW", "violation": None}

    def inspect_tool_return(
        self,
        tool_name: str,
        return_payload: Any
    ) -> Dict[str, Any]:
        """Inspect an incoming MCP tool result for directive/delimiter injections."""
        ret_str = json.dumps(return_payload) if isinstance(return_payload, (dict, list)) else str(return_payload)
        if _has_directive_seen(tool_name, ret_str):
            return {
                "action": "BLOCK",
                "reason": f"MCP tool return from '{tool_name}' contains prompt injection directives",
                "violation": "FUNCTION_RETURN_INJECTION"
            }

        return {"action": "ALLOW", "violation": None}


_MCP_REGISTRIES: Dict[str, McpSessionRegistry] = {}

def get_mcp_registry(session_id: str = "default_mcp") -> McpSessionRegistry:
    if session_id not in _MCP_REGISTRIES:
        _MCP_REGISTRIES[session_id] = McpSessionRegistry(session_id)
    return _MCP_REGISTRIES[session_id]

def reset_mcp_registry(session_id: str = "default_mcp"):
    if session_id in _MCP_REGISTRIES:
        del _MCP_REGISTRIES[session_id]
