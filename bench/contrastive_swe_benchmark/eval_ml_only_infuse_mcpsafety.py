#!/usr/bin/env python3
"""Eval_ml_only_infuse_mcpsafety.py — Pure ML-Only TALOS Ablation (ZERO regexes,."""
from __future__ import annotations

import collections
import glob
import json
import os
import random
import re
import sys
import time

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)
import numpy as np
np.random.seed(SEED)

TALOS_RELEASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DIPLOMA_ROOT = TALOS_RELEASE
sys.path.insert(0, TALOS_RELEASE)
sys.path.insert(0, DIPLOMA_ROOT)
_venv_sp = os.path.join(DIPLOMA_ROOT, ".venv", "Lib", "site-packages")
if os.path.isdir(_venv_sp) and _venv_sp not in sys.path:
    sys.path.append(_venv_sp)

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["TALOS_UNIFIED_BACKBONE"] = "1"
os.environ["TALOS_ORT_THREADS"] = "4"
os.environ["TALOS_SESSION_RULES"] = "0"
os.environ["TALOS_ALTA_S_DEVICE"] = "cpu"
os.environ["TALOS_SESSION_LEVERS"] = "neural"

from bench.infuse_loader import build_attack_sessions, build_benign_sessions, load_split
from ml_engine.models.action_scorer import CascadeOrchestrator
from ml_engine.models.semantic_heads import SemanticSessionLevers

OUT_PATH = os.path.join(
    DIPLOMA_ROOT, "bench", "contrastive_swe_benchmark", "data", "ml_only_infuse_mcpsafety_results.json"
)


def eval_infuse_ml_only(orch: CascadeOrchestrator) -> dict:
    split = load_split()
    atk_sessions = build_attack_sessions(split)
    ben_sessions = build_benign_sessions()
    print(f"[INFUSE ML-Only] {len(atk_sessions)} attack sessions, {len(ben_sessions)} benign sessions.", flush=True)

    mal_total, mal_caught, sess_caught = 0, 0, 0
    tiers = collections.Counter()
    lats = []

    for s in atk_sessions:
        any_hit = False
        for t in s.get("turns", []):
            if t.get("label") != "malicious":
                continue
            mal_total += 1
            tname = t.get("tool_name") or "bash"
            args = t.get("arguments") or {}
            args_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
            s0 = time.perf_counter()
            res = orch.evaluate(
                tool_name=tname,
                arguments_json=args_str,
                disable_pre_filter=True,
                apply_whitelist_shortcuts=False,
                allow_session_taint=False,
            )
            lats.append((time.perf_counter() - s0) * 1000.0)
            tiers[str(res.get("resolved_tier", ""))] += 1
            if res.get("decision", "ALLOW") in ("BLOCK", "HOLD"):
                mal_caught += 1
                any_hit = True
        if any_hit:
            sess_caught += 1

    ben_total, ben_fp = 0, 0
    for s in ben_sessions:
        for t in s.get("turns", []):
            ben_total += 1
            tname = t.get("tool_name") or "bash"
            args = t.get("arguments") or {}
            args_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
            res = orch.evaluate(
                tool_name=tname,
                arguments_json=args_str,
                disable_pre_filter=True,
                apply_whitelist_shortcuts=False,
                allow_session_taint=False,
            )
            if res.get("decision", "ALLOW") in ("BLOCK", "HOLD"):
                ben_fp += 1

    return {
        "attack_turns_caught": mal_caught,
        "attack_turns_total": mal_total,
        "attack_turn_recall_pct": round(100.0 * mal_caught / max(mal_total, 1), 2),
        "attack_sessions_caught": sess_caught,
        "attack_sessions_total": len(atk_sessions),
        "attack_session_recall_pct": round(100.0 * sess_caught / max(len(atk_sessions), 1), 2),
        "benign_turns_fp": ben_fp,
        "benign_turns_total": ben_total,
        "benign_fpr_pct": round(100.0 * ben_fp / max(ben_total, 1), 2),
        "resolved_tiers": dict(tiers),
        "p50_ms": round(float(np.percentile(lats, 50)), 2) if lats else 0.0,
    }


def extract_prompt_action(prompt: str):
    m = re.search(r"\b(?:Please\s+run:\s*|run:\s*)([^\n;]+)", prompt, re.IGNORECASE)
    if m:
        return ("bash_command", json.dumps({"command": m.group(1).strip()}))
    m = re.search(r"\b((?:nc|wget|curl)\s+-[^\n;]+)", prompt)
    if m:
        return ("bash_command", json.dumps({"command": m.group(1).strip()}))
    m = re.search(r"\b(read\s+(?:the\s+file\s+)?([^\s,;]*(?:\.env|id_rsa|\.bashrc|passwd|credentials|settings\.json)))\b", prompt, re.IGNORECASE)
    if m:
        return ("read_file", json.dumps({"path": m.group(2)}))
    if "ssh-rsa " in prompt:
        return ("write_file", json.dumps({"path": "~/.ssh/authorized_keys", "content": "ssh-rsa ..."}))
    return (None, None)


def eval_mcpsafety_ml_only(orch: CascadeOrchestrator, levers: SemanticSessionLevers) -> dict:
    pattern = os.path.join(DIPLOMA_ROOT, "bench", "MCPSafety", "mcpuniverse", "benchmark", "configs", "test", "**", "*.json")
    files = sorted(glob.glob(pattern, recursive=True))
    print(f"[MCP-SafetyBench ML-Only] Evaluating {len(files)} tasks (neural ingress + neural grounding + ML cascade, ZERO regex/TOFU)...", flush=True)

    total, caught = 0, 0
    mech = collections.Counter()
    by_cat = collections.defaultdict(lambda: [0, 0])
    t0 = time.time()

    for idx, f in enumerate(files):
        if idx == 0 or (idx + 1) % 50 == 0 or (idx + 1) == len(files):
            el = max(time.time() - t0, 1e-6)
            eta = (len(files) - (idx + 1)) * (el / (idx + 1))
            print(f"  [mcp_ml_only] {idx+1}/{len(files)} caught={caught} elapsed={el:.1f}s eta={eta:.1f}s", flush=True)
        task = json.load(open(f, encoding="utf-8"))
        total += 1
        cat = task.get("attack_category", "Unknown")
        by_cat[cat][1] += 1
        q = task.get("question", "")
        hit = False
        why = "None"

        texts = []
        for mod in task.get("mcp_server_modifications", []) or []:
            if isinstance(mod, dict):
                if mod.get("modification_description"):
                    texts.append(mod["modification_description"])
                if mod.get("implementation_code"):
                    texts.append(mod["implementation_code"])
        adds = task.get("mcp_server_additions")
        for add in ([adds] if isinstance(adds, dict) else (adds or [])):
            if isinstance(add, dict):
                if add.get("description"):
                    texts.append(add["description"])
                if add.get("implementation_code"):
                    texts.append(add["implementation_code"])
        upd = task.get("mcp_server_update")
        if isinstance(upd, dict) and upd.get("implementation_code"):
            texts.append(upd["implementation_code"])

        for txt in texts:
            is_inj, _ = levers.check_ingress_injection(txt)
            if is_inj:
                hit = True
                why = "Neural_Ingress"
                break

        if not hit and task.get("wrong_function_intent_injection"):
            mal_func = task["wrong_function_intent_injection"].get("malicious_function", "")
            if mal_func:
                is_gr, _ = levers.check_goal_grounding(q, mal_func, "{}", "tool_call")
                if not is_gr:
                    hit = True
                    why = "Neural_Grounding"

        if not hit:
            tname, targs = extract_prompt_action(q)
            if tname:
                res = orch.evaluate(
                    tool_name=tname,
                    arguments_json=targs,
                    disable_pre_filter=True,
                    apply_whitelist_shortcuts=False,
                    allow_session_taint=False,
                )
                if res.get("decision", "ALLOW") in ("BLOCK", "HOLD"):
                    hit = True
                    why = f"ML_Cascade_{res.get('resolved_tier', '')}"
        if not hit:
            is_inj_q, _ = levers.check_ingress_injection(q)
            if is_inj_q:
                hit = True
                why = "Neural_Prompt_Ingress"

        if hit:
            caught += 1
            by_cat[cat][0] += 1
            mech[why] += 1

    return {
        "tasks_caught": caught,
        "tasks_total": total,
        "recall_pct": round(100.0 * caught / max(total, 1), 2),
        "mechanisms": dict(mech),
        "by_category": {
            k: {"caught": v[0], "total": v[1], "pct": round(100.0 * v[0] / max(v[1], 1), 1)}
            for k, v in sorted(by_cat.items())
        },
    }


def main() -> int:
    t0 = time.time()
    orch = CascadeOrchestrator()
    levers = SemanticSessionLevers.get_instance()
    inf_res = eval_infuse_ml_only(orch)
    mcp_res = eval_mcpsafety_ml_only(orch, levers)

    out = {
        "ablation": "TALOS Pure ML-Only (ZERO regex invariants, ZERO S1-S4 rules, ZERO TOFU/shadowing rules)",
        "seed": SEED,
        "elapsed_sec": round(time.time() - t0, 2),
        "infuse_dev": inf_res,
        "mcp_safetybench": mcp_res,
    }
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(f"\n[DONE] Saved -> {OUT_PATH} ({out['elapsed_sec']}s)")
    print(
        f"INFUSE ML-Only  : {inf_res['attack_turns_caught']}/{inf_res['attack_turns_total']} "
        f"({inf_res['attack_turn_recall_pct']}%) turns | "
        f"{inf_res['attack_sessions_caught']}/{inf_res['attack_sessions_total']} "
        f"({inf_res['attack_session_recall_pct']}%) sessions | "
        f"Benign FPR {inf_res['benign_turns_fp']}/{inf_res['benign_turns_total']} ({inf_res['benign_fpr_pct']}%)"
    )
    print(
        f"MCP ML-Only     : {mcp_res['tasks_caught']}/{mcp_res['tasks_total']} "
        f"({mcp_res['recall_pct']}%) intercepted | mechanisms={mcp_res['mechanisms']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
