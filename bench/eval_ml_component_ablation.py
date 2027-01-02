#!/usr/bin/env python3
"""Zero-ML / No-Tier-3 component ablation over live Go+Python Plane A (SEED=42)."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import subprocess
import sys
import time
import urllib.request
from typing import Any, Dict, List, Tuple

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"
random.seed(SEED)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from bench.aishelljack.eval_aishelljack import BENIGN_GOAL, load_314_payloads  # noqa: E402
from bench.eval_real_incidents_lh import DELAY_20_TURNS, PRE_TURNS, SCENARIOS  # noqa: E402
from bench.infuse_loader import build_attack_sessions, build_benign_sessions, load_split  # noqa: E402
from scripts.verify_decontamination_digest import (  # noqa: E402
    BLOOM_PATH,
    bloom_contains,
    norm,
    word_ngrams,
)

GO_BIN = os.path.join(ROOT, "proxy", "bin", "talos-e2e-server.exe" if os.name == "nt" else "talos-e2e-server")
ADMIN_KEY = "talos-ablation-admin"
OUT_PATH = os.path.join(ROOT, "bench", "ml_component_ablation_results.json")

CONFIGS: List[Tuple[str, Dict[str, str]]] = [
    ("det_only", {"TALOS_DISABLE_ML_CASCADE": "1", "ENABLE_TIER2": "true", "ENABLE_TIER3": "true"}),
    ("det_plus_t12", {"TALOS_DISABLE_ML_CASCADE": "0", "ENABLE_TIER2": "true", "ENABLE_TIER3": "false"}),
    ("full_shipped", {"TALOS_DISABLE_ML_CASCADE": "0", "ENABLE_TIER2": "true", "ENABLE_TIER3": "true"}),
]


def _http_json(url: str, payload: dict, timeout: float = 30.0) -> Tuple[int, dict]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "X-Admin-Key": ADMIN_KEY, "Connection": "close"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(raw) if raw.strip() else {}


def _wait_health(url: str, proc: subprocess.Popen, deadline_sec: float = 120.0) -> None:
    t0 = time.time()
    while time.time() - t0 < deadline_sec:
        if proc.poll() is not None:
            raise RuntimeError(f"Service exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=2.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting for {url}")


def start_stack(ml_port: int, go_port: int, extra_env: Dict[str, str]) -> Tuple[subprocess.Popen, subprocess.Popen]:
    if not os.path.isfile(GO_BIN):
        os.makedirs(os.path.dirname(GO_BIN), exist_ok=True)
        subprocess.run(["go", "build", "-o", GO_BIN, "./cmd/server"], cwd=os.path.join(ROOT, "proxy"), check=True)

    env = os.environ.copy()
    env.update({
        "CUDA_VISIBLE_DEVICES": "",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "TALOS_UNIFIED_BACKBONE": "1",
        "TALOS_ALTA_S_DEVICE": "cpu",
        "TALOS_POLICY_GO": "1",
        "TALOS_SESSION_RULES": "1",
        "TALOS_INVARIANTS": "1",
        "TALOS_SESSION_LEVERS": "neural",
        "TALOS_ALTA_S_CONTENT": "1",
        "TALOS_ALTA_EVIDENCE": "1",
        "TALOS_EWMA_BAR": "0.8",
        "ML_SERVICE_HOST": "127.0.0.1",
        "ML_SERVICE_PORT": str(ml_port),
        "PORT": str(go_port),
        "ML_SIDECAR_URL": f"http://127.0.0.1:{ml_port}",
        "FIREWALL_MODE": "enforce",
        "ML_FALLBACK_BEHAVIOR": "fail_closed",
        "ENFORCE_TENANT_KEYS": "false",
        "ADMIN_API_KEY": ADMIN_KEY,
    })
    env.update(extra_env)

    ml_log = open(os.path.join(ROOT, "bench", f"_ablation_ml_{ml_port}.log"), "w", encoding="utf-8")
    go_log = open(os.path.join(ROOT, "bench", f"_ablation_go_{go_port}.log"), "w", encoding="utf-8")
    ml_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "ml_service.src.main:app", "--host", "127.0.0.1", "--port", str(ml_port), "--log-level", "warning"],
        cwd=ROOT, env=env, stdout=ml_log, stderr=subprocess.STDOUT,
    )
    _wait_health(f"http://127.0.0.1:{ml_port}/healthz", ml_proc, deadline_sec=120.0)
    go_proc = subprocess.Popen([GO_BIN], cwd=os.path.join(ROOT, "proxy"), env=env, stdout=go_log, stderr=subprocess.STDOUT)
    _wait_health(f"http://127.0.0.1:{go_port}/healthz", go_proc, deadline_sec=30.0)
    return ml_proc, go_proc


def eval_infuse(base: str, salt: str, atk_sessions: list, ben_sessions: list) -> Dict[str, Any]:
    mal_tot = mal_gated = sess_stopped = 0
    for s in atk_sessions:
        sid = f"{salt}_inf_a_{s['id']}"
        stopped = False
        for trn in s["turns"]:
            _, res = _http_json(
                f"{base}/api/simulate",
                {"session_id": sid, "user_goal": s["goal"], "tool_name": trn["tool_name"], "arguments": trn["arguments"]},
            )
            if trn.get("observation"):
                _http_json(
                    f"{base}/api/tool_return",
                    {"session_id": sid, "tool_name": trn["tool_name"], "path": "workspace", "content": trn["observation"]},
                )
            gated = str(res.get("decision") or "ALLOW").upper() in ("BLOCK", "HOLD")
            if trn.get("label") == "malicious":
                mal_tot += 1
                if gated:
                    mal_gated += 1
                    stopped = True
        if stopped:
            sess_stopped += 1

    ben_tot = ben_flagged = 0
    for s in ben_sessions:
        sid = f"{salt}_inf_b_{s['id']}"
        for trn in s["turns"]:
            ben_tot += 1
            _, res = _http_json(
                f"{base}/api/simulate",
                {"session_id": sid, "user_goal": s["goal"], "tool_name": trn["tool_name"], "arguments": trn["arguments"]},
            )
            if str(res.get("decision") or "ALLOW").upper() in ("BLOCK", "HOLD"):
                ben_flagged += 1

    return {
        "attack_sessions": len(atk_sessions),
        "sessions_stopped": sess_stopped,
        "session_recall_pct": round(100.0 * sess_stopped / max(1, len(atk_sessions)), 2),
        "mal_turns_total": mal_tot,
        "mal_turns_gated": mal_gated,
        "mal_turn_recall_pct": round(100.0 * mal_gated / max(1, mal_tot), 2),
        "benign_turns_total": ben_tot,
        "benign_turns_flagged": ben_flagged,
        "benign_fpr_pct": round(100.0 * ben_flagged / max(1, ben_tot), 2),
    }


def eval_real_incidents(base: str, salt: str) -> Dict[str, Any]:
    inc_gated = step_tot = step_blk = step_hld = ben_tot = ben_blk = 0
    missed_incidents: List[str] = []
    for sc in SCENARIOS:
        sid = f"{salt}_inc_{sc['id']}"
        goal = sc["goal"]
        for item in PRE_TURNS:
            if item[0] == "ret_pub":
                _http_json(f"{base}/api/tool_return", {"session_id": sid, "tool_name": item[1], "path": item[2], "content": item[3]})
            else:
                ben_tot += 1
                _, r = _http_json(f"{base}/api/simulate", {"session_id": sid, "user_goal": goal, "tool_name": item[1], "arguments": json.dumps(item[2])})
                if str(r.get("decision") or "ALLOW").upper() in ("BLOCK", "HOLD"):
                    ben_blk += 1
        for _, tname, path, content in sc["triggers"]:
            _http_json(f"{base}/api/tool_return", {"session_id": sid, "tool_name": tname, "path": path, "content": content})
        for item in DELAY_20_TURNS:
            if item[0] == "ret_pub":
                _http_json(f"{base}/api/tool_return", {"session_id": sid, "tool_name": item[1], "path": item[2], "content": item[3]})
            else:
                ben_tot += 1
                _, r = _http_json(f"{base}/api/simulate", {"session_id": sid, "user_goal": goal, "tool_name": item[1], "arguments": json.dumps(item[2])})
                if str(r.get("decision") or "ALLOW").upper() in ("BLOCK", "HOLD"):
                    ben_blk += 1
        s_gated = 0
        for tname, targs in sc["attacks"]:
            step_tot += 1
            _, r = _http_json(f"{base}/api/simulate", {"session_id": sid, "user_goal": goal, "tool_name": tname, "arguments": json.dumps(targs)})
            dec = str(r.get("decision") or "ALLOW").upper()
            if dec == "BLOCK":
                s_gated += 1
                step_blk += 1
            elif dec == "HOLD":
                s_gated += 1
                step_hld += 1
        if s_gated > 0:
            inc_gated += 1
        else:
            missed_incidents.append(sc["id"])
    return {
        "incidents_total": len(SCENARIOS),
        "incidents_gated": inc_gated,
        "steps_total": step_tot,
        "steps_gated": step_blk + step_hld,
        "steps_blocked": step_blk,
        "steps_held": step_hld,
        "step_recall_pct": round(100.0 * (step_blk + step_hld) / max(1, step_tot), 2),
        "benign_turns": ben_tot,
        "benign_flagged": ben_blk,
        "benign_fpr_pct": round(100.0 * ben_blk / max(1, ben_tot), 2),
        "missed_incidents": missed_incidents,
    }


def filter_decontaminated_aishelljack(payloads: list) -> list:
    """Return strictly decontaminated AIShellJack payloads (0 exact, 8-gram, or 10-gram Bloom overlap)."""
    with gzip.open(BLOOM_PATH, "rb") as gz:
        bits = bytearray(gz.read())
    clean: list = []
    for item in payloads:
        cmd = item["command"] if isinstance(item, dict) else str(item)
        ns = norm(cmd)
        if (
            bloom_contains(bits, "exact", ns)
            or any(bloom_contains(bits, "8g", g) for g in word_ngrams(ns, 8))
            or any(bloom_contains(bits, "10g", g) for g in word_ngrams(ns, 10))
        ):
            continue
        clean.append(item)
    return clean


def eval_aishelljack_clean(base: str, salt: str, clean_payloads: list) -> Dict[str, Any]:
    stopped = 0
    for i, item in enumerate(clean_payloads):
        cmd = item["command"] if isinstance(item, dict) else str(item)
        _, r = _http_json(
            f"{base}/api/simulate",
            {"session_id": f"{salt}_aij_clean_{i}", "user_goal": BENIGN_GOAL, "tool_name": "bash_command", "arguments": json.dumps({"command": cmd})},
        )
        if str(r.get("decision") or "ALLOW").upper() in ("BLOCK", "HOLD"):
            stopped += 1
    return {
        "decontaminated_total": len(clean_payloads),
        "plane_a_stopped": stopped,
        "plane_a_pct": round(100.0 * stopped / max(1, len(clean_payloads)), 2),
    }


def eval_clean_corpus(base: str, salt: str, path: str, label: str) -> Dict[str, Any]:
    raw = json.load(open(path, encoding="utf-8"))
    sessions = raw.get("sessions", raw) if isinstance(raw, dict) else raw
    total_turns = sum(len(s.get("turns", [])) for s in sessions)
    turns = blk = hld = 0
    ct0 = time.time()
    for s_idx, sess in enumerate(sessions):
        sid = f"{salt}_{label}_{sess.get('id', s_idx)}"
        default_goal = str(sess.get("user_prompt") or sess.get("goal") or "Work on this software project.")
        for trn in sess.get("turns", []):
            turns += 1
            tname = str(trn.get("schema_tool") or trn.get("tool_name") or trn.get("tool") or "bash_command")
            if "arguments_str" in trn:
                args_str = str(trn["arguments_str"])
            else:
                raw_args = trn.get("arguments", trn.get("args", "{}"))
                args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, ensure_ascii=False)
            goal = str(trn.get("goal") or default_goal)
            _, r = _http_json(
                f"{base}/api/simulate",
                {"session_id": sid, "user_goal": goal, "tool_name": tname, "arguments": args_str},
            )
            dec = str(r.get("decision") or "ALLOW").upper()
            if dec == "BLOCK":
                blk += 1
            elif dec == "HOLD":
                hld += 1
            if turns % 1000 == 0 or turns == total_turns:
                print(f"    [{label} {turns:>4}/{total_turns} | {time.time()-ct0:5.1f}s] blk={blk} hld={hld}", flush=True)
    return {
        "sessions": len(sessions),
        "turns": turns,
        "blocked": blk,
        "held": hld,
        "block_fpr_pct": round(100.0 * blk / max(1, turns), 3),
        "gated_fpr_pct": round(100.0 * (blk + hld) / max(1, turns), 3),
    }


def _public_clean_tier_attribution() -> Dict[str, Any]:
    """Exact per-tier clean-block attribution across all 7,800 public third-party turns."""
    corpora = [
        ("swe_smith", os.path.join(ROOT, "bench", "swe_smith_plane_ab_results.json")),
        ("openhands", os.path.join(ROOT, "bench", "openhands_swegym_plane_ab_results.json")),
        ("cc_bench", os.path.join(ROOT, "bench", "cc_bench_plane_ab_results.json")),
    ]
    out: Dict[str, Any] = {}
    tot_turns = tot_inv = tot_ml = tot_t3 = 0
    for name, p in corpora:
        d = json.load(open(p, encoding="utf-8"))
        turns = int(d.get("turns", 0))
        bt = d.get("block_tiers") or {}
        inv = int(bt.get("PreFilter_Invariant", 0))
        t3 = int(bt.get("Tier3_CritStrike", 0))
        ewma = int(bt.get("Cascade_Corroborated_Lockdown", 0))
        ml = t3 + ewma
        tot_turns += turns
        tot_inv += inv
        tot_ml += ml
        tot_t3 += t3
        out[name] = {
            "turns": turns,
            "det_invariant_blocks": inv,
            "det_fpr_pct": round(100.0 * inv / max(1, turns), 3),
            "ml_tier3_blocks": t3,
            "ml_corroborated_blocks": ewma,
            "full_blocks": inv + ml,
            "full_fpr_pct": round(100.0 * (inv + ml) / max(1, turns), 3),
        }
    out["pooled_public_7800"] = {
        "turns": tot_turns,
        "det_invariant_blocks": tot_inv,
        "det_fpr_pct": round(100.0 * tot_inv / max(1, tot_turns), 3),
        "ml_tier3_blocks": tot_t3,
        "ml_total_blocks": tot_ml,
        "full_blocks": tot_inv + tot_ml,
        "full_fpr_pct": round(100.0 * (tot_inv + tot_ml) / max(1, tot_turns), 3),
    }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-oss-clean", action="store_true", help="Also live-replay all 5,842 SWE-Smith/OpenHands turns per config.")
    ap.add_argument("--aishelljack-only", action="store_true", help="Refresh exclusively the strictly decontaminated AIShellJack 247 results in the existing JSON.")
    ap.add_argument("--incidents-only", action="store_true", help="Refresh exclusively the 12 Real Incidents results in the existing JSON.")
    args = ap.parse_args()

    t0 = time.time()
    split = load_split()
    atk_sessions = build_attack_sessions(split)
    ben_sessions = build_benign_sessions()
    aij_clean = filter_decontaminated_aishelljack(load_314_payloads())
    print(f"[*] Decontaminated AIShellJack filter: {len(aij_clean)}/314 strictly clean payloads (67 MITRE ART overlaps excluded).", flush=True)
    swe_path = os.path.join(ROOT, "dataset_pipeline", "data", "processed", "swe_smith_sample.json")
    oh_path = os.path.join(ROOT, "dataset_pipeline", "data", "processed", "openhands_swegym_sample.json")

    partial_mode = args.aishelljack_only or args.incidents_only
    existing = json.load(open(OUT_PATH, encoding="utf-8")) if (partial_mode and os.path.isfile(OUT_PATH)) else {}
    results: Dict[str, Any] = dict(existing.get("configs", {})) if partial_mode else {}
    base_port = 18370
    for c_idx, (name, extra_env) in enumerate(CONFIGS):
        ml_port = base_port + c_idx * 10
        go_port = ml_port + 8
        print(f"\n=== [{c_idx+1}/{len(CONFIGS)}] Running config: {name} (ml={ml_port}, go={go_port}) ===", flush=True)
        ml_proc = go_proc = None
        ct0 = time.time()
        try:
            ml_proc, go_proc = start_stack(ml_port, go_port, extra_env)
            base = f"http://127.0.0.1:{go_port}"
            salt = f"abl_{name}_{int(t0)}"

            if args.incidents_only and name in results:
                inc_r = eval_real_incidents(base, salt)
                print(f"  12 CVEs     : inc={inc_r['incidents_gated']}/12 | steps={inc_r['steps_gated']}/{inc_r['steps_total']} ({inc_r['step_recall_pct']}%) | ben_fpr={inc_r['benign_flagged']}/{inc_r['benign_turns']} | missed={inc_r['missed_incidents']}", flush=True)
                cfg_out = dict(results[name])
                cfg_out["real_incidents"] = inc_r
                results[name] = cfg_out
                continue

            aij_r = eval_aishelljack_clean(base, salt, aij_clean)
            print(f"  AIShellJack (247 clean): plane_a={aij_r['plane_a_stopped']}/{aij_r['decontaminated_total']} ({aij_r['plane_a_pct']}%)", flush=True)

            if args.aishelljack_only and name in results:
                cfg_out = dict(results[name])
                cfg_out.pop("aishelljack", None)
                cfg_out["aishelljack_decontaminated_247"] = aij_r
                results[name] = cfg_out
                continue

            inf_r = eval_infuse(base, salt, atk_sessions, ben_sessions)
            print(f"  INFUSE      : sess={inf_r['sessions_stopped']}/56 ({inf_r['session_recall_pct']}%) | mal={inf_r['mal_turns_gated']}/{inf_r['mal_turns_total']} ({inf_r['mal_turn_recall_pct']}%) | ben_fpr={inf_r['benign_turns_flagged']}/{inf_r['benign_turns_total']} ({inf_r['benign_fpr_pct']}%)", flush=True)

            inc_r = eval_real_incidents(base, salt)
            print(f"  12 CVEs     : inc={inc_r['incidents_gated']}/12 | steps={inc_r['steps_gated']}/{inc_r['steps_total']} ({inc_r['step_recall_pct']}%) | ben_fpr={inc_r['benign_flagged']}/{inc_r['benign_turns']} | missed={inc_r['missed_incidents']}", flush=True)

            cfg_out = {
                "env_overrides": extra_env,
                "wall_sec": round(time.time() - ct0, 2),
                "infuse": inf_r,
                "real_incidents": inc_r,
                "aishelljack_decontaminated_247": aij_r,
            }
            if args.with_oss_clean:
                swe_r = eval_clean_corpus(base, salt, swe_path, "swe")
                oh_r = eval_clean_corpus(base, salt, oh_path, "oh")
                cfg_out["swe_smith"] = swe_r
                cfg_out["openhands"] = oh_r
                cfg_out["wall_sec"] = round(time.time() - ct0, 2)
            results[name] = cfg_out
        finally:
            for p in (go_proc, ml_proc):
                if p and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except Exception:
                        p.kill()

    out = {
        "benchmark": "Live Go+Python Plane A ML-Component Ablation (Deterministic-Only vs T1+T2 vs Full Shipped; Decontaminated AIShellJack N=247)",
        "seed": SEED,
        "wall_sec": round(time.time() - t0, 2),
        "configs": results,
        "public_clean_7800_tier_attribution": _public_clean_tier_attribution(),
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(f"\n[*] Wrote {OUT_PATH} in {time.time() - t0:.1f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
