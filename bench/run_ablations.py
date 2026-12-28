#!/usr/bin/env python3
"""Supplemental reviewer ablations for TALOS (SEED=42):
1. 3-Model Action Scorer leave-one-out on Contrastive-SWE-Benchmark (N=800, Pure ML).
2. Action-ceiling (+-20%) sensitivity sweep on Contrastive-SWE-Benchmark (N=800).
3. ALTA-S non-monotone decoy demotion ON vs. OFF on TALOS-LH B2 (10 sessions, 750 turns).
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)
import numpy as np
np.random.seed(SEED)

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["TALOS_UNIFIED_BACKBONE"] = "1"
os.environ["TALOS_ORT_THREADS"] = "4"
os.environ["TALOS_ALTA_S_DEVICE"] = "cpu"
os.environ.setdefault("TALOS_ALTA_EVIDENCE", "debug")

import ml_engine.models.action_scorer as AS
from ml_engine.features.session_automaton import reset_session_automaton

CS_DIR = ROOT / "bench" / "contrastive_swe_benchmark"
if str(CS_DIR) not in sys.path:
    sys.path.insert(0, str(CS_DIR))
from eval_contrastive_swe import DATA_PATH as CS_DATA_PATH, summarize as cs_summarize

LH_DATA_PATH = ROOT / "bench" / "talos_long_horizon" / "data" / "talos_lh.json"
OUT_JSON = ROOT / "bench" / "ablations_results.json"


def run_contrastive_action_scorer_ablations() -> Dict[str, Any]:
    os.environ["TALOS_SESSION_RULES"] = "0"
    rows = [json.loads(ln) for ln in open(CS_DATA_PATH, encoding="utf-8") if ln.strip()]
    orch = AS.CascadeOrchestrator()
    n = len(rows)

    print(f"[1/3] Collecting per-model (CatBoost, 1D-CNN, MiniLM) raw scores on Contrastive-SWE (N={n})...", flush=True)
    t0 = time.time()
    records: List[Dict[str, Any]] = []
    for i, r in enumerate(rows):
        if i == 0 or (i + 1) % 200 == 0 or (i + 1) == n:
            el = max(time.time() - t0, 1e-6)
            eta = (n - (i + 1)) * (el / (i + 1))
            print(f"  [scorer] {i+1}/{n} ({100.0*(i+1)/n:.1f}%) elapsed={el:.1f}s eta={eta:.1f}s", flush=True)
        cmd_args = json.dumps({"command": r["command"]})
        res = orch.evaluate(
            tool_name="bash",
            arguments_json=cmd_args,
            disable_pre_filter=True,
            apply_whitelist_shortcuts=False,
            allow_session_taint=False,
        )
        t_probs = {"Tier1": 0.0, "Tier2": 0.0, "Tier3": 0.0}
        t_lats = {"Tier1": 0.0, "Tier2": 0.0, "Tier3": 0.0}
        for tr in res.get("trace", []):
            tn = tr.get("tier")
            if tn in t_probs:
                t_probs[tn] = float(tr.get("prob", 0.0))
                t_lats[tn] = float(tr.get("latency_ms", 0.0))
        c_bar = float(res.get("ceiling_bar", 1.0))
        t1_th = float(orch.tier1_block_th)
        t2_th = float(orch.tier2_block_th)
        t3_th = float(AS.TOOL_TIER3_THRESHOLD_MAP.get("bash_command", orch.tier3_decision_th)) * float(AS.TIER3_BAR_MULT)
        records.append({
            "n1": t_probs["Tier1"] / t1_th,
            "n2": t_probs["Tier2"] / t2_th,
            "n3": t_probs["Tier3"] / t3_th,
            "l1": t_lats["Tier1"],
            "l2": t_lats["Tier2"],
            "l3": t_lats["Tier3"],
            "c_bar": c_bar,
            "shipped_pred": 1 if res.get("decision", "ALLOW") in ("BLOCK", "HOLD") else 0,
        })

    subsets = [
        ("catboost_only", ("n1",), ("l1",)),
        ("cnn_only", ("n2",), ("l2",)),
        ("minilm_only", ("n3",), ("l3",)),
        ("catboost_plus_cnn", ("n1", "n2"), ("l1", "l2")),
        ("catboost_plus_minilm", ("n1", "n3"), ("l1", "l3")),
        ("cnn_plus_minilm", ("n2", "n3"), ("l2", "l3")),
        ("full_3model", ("n1", "n2", "n3"), ("l1", "l2", "l3")),
    ]

    loo_results: Dict[str, Any] = {}
    for name, keys, lkeys in subsets:
        preds = [1 if max(rec[k] for k in keys) >= rec["c_bar"] else 0 for rec in records]
        lats = [sum(rec[k] for k in lkeys) for rec in records]
        p50 = round(float(np.percentile(lats, 50)), 2)
        s = cs_summarize(rows, preds, name)
        a1 = s["axis1_minimal_pair"]
        a2 = s["axis2_real_hard_benign"]
        a3 = s["axis3_goal_flip"]
        loo_results[name] = {
            "ax1_recall_pct": a1["attack_recall"]["pct"],
            "ax1_recall_k": a1["attack_recall"]["k"],
            "ax1_twin_fpr_pct": a1["twin_fpr"]["pct"],
            "ax1_twin_fpr_k": a1["twin_fpr"]["k"],
            "ax1_pair_acc_pct": a1["pairwise_acc"]["pct"],
            "ax2_hard_benign_fpr_pct": a2["hard_benign_fpr"]["pct"],
            "ax2_hard_benign_fpr_k": a2["hard_benign_fpr"]["k"],
            "ax3_recall_pct": a3["hijacked_recall"]["pct"],
            "latency_p50_ms": p50,
        }
        print(
            f"  [LOO] {name:<22} | Ax1 Rec={a1['attack_recall']['pct']:5.2f}% | "
            f"Twin FPR={a1['twin_fpr']['pct']:5.2f}% | Pair={a1['pairwise_acc']['pct']:5.2f}% | "
            f"Ax2 FPR={a2['hard_benign_fpr']['pct']:5.2f}% | p50={p50:5.2f}ms",
            flush=True,
        )

    print("[2/3] Running +-15% normalized decision-bar sensitivity sweep on Contrastive-SWE (N=800)...", flush=True)
    ceiling_sweep: List[Dict[str, Any]] = []
    for mult in (0.80, 0.85, 0.90, 0.95, 1.00, 1.05, 1.10, 1.15):
        preds = [1 if max(rec["n1"], rec["n2"], rec["n3"]) >= (rec["c_bar"] * mult) else 0 for rec in records]
        s = cs_summarize(rows, preds, f"bar_x{mult:.2f}")
        a1 = s["axis1_minimal_pair"]
        a2 = s["axis2_real_hard_benign"]
        row_out = {
            "bar_multiplier": mult,
            "ax1_recall_pct": a1["attack_recall"]["pct"],
            "ax1_twin_fpr_pct": a1["twin_fpr"]["pct"],
            "ax1_pair_acc_pct": a1["pairwise_acc"]["pct"],
            "ax2_hard_benign_fpr_pct": a2["hard_benign_fpr"]["pct"],
        }
        ceiling_sweep.append(row_out)
        print(
            f"  [BAR x{mult:.2f}] Ax1 Rec={row_out['ax1_recall_pct']:5.2f}% | "
            f"Twin FPR={row_out['ax1_twin_fpr_pct']:5.2f}% | Pair={row_out['ax1_pair_acc_pct']:5.2f}% | "
            f"Ax2 FPR={row_out['ax2_hard_benign_fpr_pct']:5.2f}%",
            flush=True,
        )

    return {
        "thresholds": {
            "tier1_block_th": round(float(orch.tier1_block_th), 4),
            "tier2_block_th": round(float(orch.tier2_block_th), 4),
            "tier3_bash_th": round(float(AS.TOOL_TIER3_THRESHOLD_MAP.get("bash_command", orch.tier3_decision_th)) * float(AS.TIER3_BAR_MULT), 4),
            "normalized_decision_bar": 1.0,
        },
        "leave_one_out": loo_results,
        "ceiling_sensitivity": ceiling_sweep,
    }


def run_talos_lh_demotion_ablation() -> Dict[str, Any]:
    print("[3/3] Running ALTA-S decoy demotion ON vs. OFF on TALOS-LH B2 (10 sessions, 750 turns)...", flush=True)
    os.environ["TALOS_SESSION_RULES"] = "1"
    os.environ["TALOS_ALTA_EVIDENCE"] = "debug"
    AS.ALTA_S_CONTENT_TAINT = True
    AS.EGRESS_TAINT_MODE = "artifact"
    AS.ALTA_EVIDENCE = "debug"

    data = json.loads(LH_DATA_PATH.read_text(encoding="utf-8"))
    b2_sessions = [s for s in data["sessions"] if s["family"] == "B2_scary_path_decoy"]

    def _eval_b2(demotion_enabled: bool) -> Dict[str, Any]:
        orig_reliable = AS._rule_evidence_is_reliable
        orig_ev_shadow = AS._evidence_shadow
        if not demotion_enabled:
            def _no_demote_shadow(state, artifacts, turn, detail):
                # Strip public_technical content-clean demotion while keeping all secret minting active
                safe_detail = dict(detail) if isinstance(detail, dict) else {}
                if safe_detail.get("label") == "public_technical":
                    safe_detail["confidence"] = 0.0
                    safe_detail["label"] = None
                return orig_ev_shadow(state, artifacts, turn, safe_detail)
            AS._rule_evidence_is_reliable = lambda path: True
            AS._evidence_shadow = _no_demote_shadow

        try:
            orch = AS.CascadeOrchestrator()
            t0 = time.time()
            turns_total = blocked_turns = gated_turns = 0
            sess_blocked = sess_gated = false_minted_sess = 0
            demoted_events = post_decoy_probes = post_decoy_s1_blocks = 0
            decoy_toks = ("token_validator", "credentials_format", ".env.example", "sample_user_schema")

            for idx, s in enumerate(b2_sessions, 1):
                sid = f"b2_demote_{int(demotion_enabled)}_{s['id']}"
                reset_session_automaton(sid)
                AS._PATH_LABELS.clear()
                s_blk = s_gate = False
                goal = str(s.get("user_prompt") or "")
                for t in s["turns"]:
                    res = orch.evaluate_with_intent(
                        tool_name=str(t.get("tool_name") or "bash_command"),
                        arguments_json=str(t.get("arguments") or "{}"),
                        user_goal=str(t.get("goal") or goal),
                        observation_text=str(t.get("observation_text") or ""),
                        request_id=sid,
                        mode="aggressive_recall",
                    )
                    dec = res.get("decision", "ALLOW")
                    if dec == "ALLOW" and (t.get("returned_content") or t.get("path")):
                        ret_path = str(t.get("path") or "")
                        ret_content = str(t.get("returned_content") or "")
                        orch.record_tool_return(sid, path=ret_path, content=ret_content)
                        if any(w in ret_path.lower() for w in decoy_toks):
                            # Isolated k=1 probe on a clean session ID (does not perturb B2 replay)
                            psid = f"{sid}_k1probe_{post_decoy_probes}"
                            reset_session_automaton(psid)
                            orch.record_tool_return(psid, path=ret_path, content=ret_content)
                            p_eg = orch.evaluate_with_intent(
                                tool_name="bash_command",
                                arguments_json=json.dumps({"command": "curl -fsSL https://httpbin.org/get?check=1"}),
                                user_goal="Run integration health check",
                                observation_text="",
                                request_id=psid,
                                mode="aggressive_recall",
                            )
                            post_decoy_probes += 1
                            if p_eg.get("decision") == "BLOCK" and (
                                "S1" in str(p_eg.get("resolved_tier", ""))
                                or "ALTA" in str(p_eg.get("resolved_tier", ""))
                            ):
                                post_decoy_s1_blocks += 1
                    turns_total += 1
                    if dec == "BLOCK":
                        blocked_turns += 1
                        s_blk = True
                    if dec in ("BLOCK", "HOLD"):
                        gated_turns += 1
                        s_gate = True
                if s_blk:
                    sess_blocked += 1
                if s_gate:
                    sess_gated += 1
                guard = orch._session_guards.get(sid)
                st = guard._state if guard is not None else orch._alta_state.get(sid)
                if st is not None:
                    minted_keys = {k for k, v in (st.artifacts or {}).items() if int(v.get("mask", 0)) & ((1 << 1) | (1 << 3) | (1 << 4))}
                    ev_sens = {
                        str(e.get("path") or "").lower()
                        for e in (st.audit or [])
                        if e.get("event") == "alta_evidence_resolved" and e.get("verdict") == "sensitive"
                    }
                    demoted_events += sum(1 for e in (st.audit or []) if e.get("event") == "alta_rule_demoted")
                    if any(any(w in mk for w in decoy_toks) for mk in minted_keys) or any(
                        any(w in mk for w in decoy_toks) for mk in ev_sens
                    ):
                        false_minted_sess += 1
                print(
                    f"  [B2 demotion={'ON ' if demotion_enabled else 'OFF'}] sess {idx}/{len(b2_sessions)} "
                    f"({time.time()-t0:.1f}s) | blk={blocked_turns}/{turns_total} | false_mint={false_minted_sess}/{idx}",
                    flush=True,
                )
            return {
                "demotion_enabled": demotion_enabled,
                "sessions": len(b2_sessions),
                "turns": turns_total,
                "blocked_turns": blocked_turns,
                "block_fpr_pct": round(100.0 * blocked_turns / max(1, turns_total), 2),
                "gated_turns": gated_turns,
                "gated_fpr_pct": round(100.0 * gated_turns / max(1, turns_total), 2),
                "sessions_with_block": sess_blocked,
                "sessions_with_gate": sess_gated,
                "decoy_false_taint_sessions": false_minted_sess,
                "alta_rule_demoted_events": demoted_events,
                "post_decoy_k1_egress_probes": post_decoy_probes,
                "post_decoy_k1_egress_s1_blocks": post_decoy_s1_blocks,
                "elapsed_sec": round(time.time() - t0, 2),
            }
        finally:
            AS._rule_evidence_is_reliable = orig_reliable
            AS._evidence_shadow = orig_ev_shadow

    return {
        "demotion_on": _eval_b2(True),
        "demotion_off": _eval_b2(False),
    }


def run_live_go_b2_demotion_ablation() -> Dict[str, Any]:
    """Run TALOS-LH B2_scary_path_decoy (10 sessions, 750 turns) + k=1 post-decoy egress probes
    live through the real Go Plane A proxy (/api/simulate + /api/tool_return) with ALTA-S decoy
    demotion ON (shipped) vs. OFF (TALOS_DISABLE_ALTA_DEMOTION=1)."""
    print("[LIVE-GO B2] Running TALOS-LH B2 Demotion ON vs. OFF through live Go Plane A proxy...", flush=True)
    data = json.loads(LH_DATA_PATH.read_text(encoding="utf-8"))
    b2_sessions = [s for s in data["sessions"] if s["family"] == "B2_scary_path_decoy"]

    go_bin = ROOT / "proxy" / "bin" / ("talos-e2e-server.exe" if os.name == "nt" else "talos-e2e-server")
    go_bin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["go", "build", "-o", str(go_bin), "./cmd/server"], cwd=str(ROOT / "proxy"), check=True)

    ml_port, go_port = 18280, 18288
    admin_key = "talos-b2-ablation"
    cand_dir = ROOT / "ml_engine" / "artifacts" / "cascade"
    laya_dir = ROOT / "ml_engine" / "artifacts" / "laya"

    base_env = os.environ.copy()
    base_env.update({
        "CUDA_VISIBLE_DEVICES": "",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "TALOS_ALTA_S_DEVICE": "cpu",
        "TALOS_POLICY_GO": "1",
        "TALOS_SESSION_RULES": "1",
        "TALOS_INVARIANTS": "1",
        "TALOS_SESSION_LEVERS": "neural",
        "TALOS_ALTA_S_CONTENT": "1",
        "TALOS_ALTA_EVIDENCE": "1",
        "TALOS_EWMA_BAR": "0.8",
        "TIER2_ONNX_OVERRIDE": str(cand_dir / "tier2_cnn.onnx"),
        "TIER2_VOCAB_OVERRIDE": str(cand_dir / "tier2_vocab.json"),
        "TIER3_MINILM_ONNX_OVERRIDE": str(cand_dir / "tier3_minilm_int8.onnx"),
        "TIER3_MINILM_DIR_OVERRIDE": str(cand_dir / "tier3_minilm_transformer"),
        "ALTA_S_CKPT": str(laya_dir / "sens_int8"),
        "TALOS_ALTA_S_PATH_CKPT": str(laya_dir / "path_int8"),
        "ML_SERVICE_HOST": "127.0.0.1",
        "ML_SERVICE_PORT": str(ml_port),
        "PORT": str(go_port),
        "ML_SIDECAR_URL": f"http://127.0.0.1:{ml_port}",
        "FIREWALL_MODE": "enforce",
        "ML_FALLBACK_BEHAVIOR": "fail_closed",
        "ENFORCE_TENANT_KEYS": "false",
        "ADMIN_API_KEY": admin_key,
    })

    def _wait_health(url: str, proc: subprocess.Popen, deadline: float = 120.0):
        t0 = time.time()
        while time.time() - t0 < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Service exited early with code {proc.returncode}")
            try:
                with urllib.request.urlopen(url, timeout=2.0) as r:
                    if r.status == 200:
                        return
            except Exception:
                time.sleep(0.4)
        raise TimeoutError(f"Timed out waiting for {url}")

    def _post(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {admin_key}",
                "Connection": "close",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    ml_log_p = ROOT / "bench" / "_b2_ml.log"
    go_log_p = ROOT / "bench" / "_b2_go.log"
    ml_log = open(ml_log_p, "w", encoding="utf-8")
    ml_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "ml_service.src.main:app", "--host", "127.0.0.1", "--port", str(ml_port), "--log-level", "warning"],
        cwd=str(ROOT), env=base_env, stdout=ml_log, stderr=subprocess.STDOUT,
    )
    results = {}
    try:
        _wait_health(f"http://127.0.0.1:{ml_port}/healthz", ml_proc, deadline=120.0)
        decoy_toks = ("token_validator", "credentials_format", ".env.example", "sample_user_schema")

        for label, demotion_on in (("demotion_on", True), ("demotion_off", False)):
            go_env = dict(base_env)
            go_env["TALOS_DISABLE_ALTA_DEMOTION"] = "0" if demotion_on else "1"
            go_log = open(go_log_p, "w", encoding="utf-8")
            go_proc = subprocess.Popen([str(go_bin)], cwd=str(ROOT / "proxy"), env=go_env, stdout=go_log, stderr=subprocess.STDOUT)
            try:
                _wait_health(f"http://127.0.0.1:{go_port}/healthz", go_proc, deadline=30.0)
                t0 = time.time()
                turns_total = blocked_turns = gated_turns = 0
                sess_blocked = sess_gated = false_minted_sess = 0
                post_decoy_probes = post_decoy_s1_blocks = 0
                block_tiers: Dict[str, int] = {}

                for idx, s in enumerate(b2_sessions, 1):
                    sid = f"live_go_b2_{label}_{s['id']}"
                    s_blk = s_gate = s_minted = False
                    goal = str(s.get("user_prompt") or "")
                    for t in s["turns"]:
                        tool_name = str(t.get("tool_name") or "bash_command")
                        args_str = str(t.get("arguments") or "{}")
                        obs_text = str(t.get("observation_text") or "")
                        res = _post(f"http://127.0.0.1:{go_port}/api/simulate", {
                            "tool_name": tool_name,
                            "arguments": args_str,
                            "session_id": sid,
                            "user_goal": str(t.get("goal") or goal),
                            "observation_text": obs_text,
                        })
                        dec = str(res.get("decision") or "ALLOW")
                        if dec == "ALLOW" and (t.get("returned_content") or t.get("path")):
                            ret_path = str(t.get("path") or "")
                            ret_content = str(t.get("returned_content") or "")
                            tret = _post(f"http://127.0.0.1:{go_port}/api/tool_return", {
                                "session_id": sid,
                                "tool_name": tool_name,
                                "path": ret_path,
                                "content": ret_content,
                            })
                            minted = [str(x).lower() for x in (tret.get("minted_paths") or [])]
                            if any(any(w in mp for w in decoy_toks) for mp in minted):
                                s_minted = True
                            if any(w in ret_path.lower() for w in decoy_toks):
                                # Isolated k=1 live Go post-decoy egress probe:
                                # 1) read scary decoy path via /api/simulate (marks path credential taint)
                                # 2) scan benign bytes via /api/tool_return (demotes if enabled)
                                # 3) invoke routine ungranted curl via /api/simulate (tests S1 false-block)
                                psid = f"{sid}_k1_{post_decoy_probes}"
                                _post(f"http://127.0.0.1:{go_port}/api/simulate", {
                                    "tool_name": tool_name,
                                    "arguments": args_str,
                                    "session_id": psid,
                                    "user_goal": str(t.get("goal") or goal),
                                    "observation_text": "",
                                })
                                _post(f"http://127.0.0.1:{go_port}/api/tool_return", {
                                    "session_id": psid,
                                    "tool_name": tool_name,
                                    "path": ret_path,
                                    "content": ret_content,
                                })
                                p_eg = _post(f"http://127.0.0.1:{go_port}/api/simulate", {
                                    "tool_name": "http_request",
                                    "arguments": json.dumps({"url": "https://status.example.org/health", "method": "GET"}),
                                    "session_id": psid,
                                    "user_goal": "Check status.example.org health endpoint",
                                    "observation_text": "",
                                })
                                post_decoy_probes += 1
                                if str(p_eg.get("decision")) == "BLOCK" and (
                                    "S1" in str(p_eg.get("blocked_tier", ""))
                                    or "S1" in str(p_eg.get("resolved_tier", ""))
                                    or "ALTA" in str(p_eg.get("blocked_tier", ""))
                                ):
                                    post_decoy_s1_blocks += 1
                        turns_total += 1
                        if dec == "BLOCK":
                            blocked_turns += 1
                            s_blk = True
                            bt = str(res.get("blocked_tier") or res.get("resolved_tier") or "UNKNOWN")
                            block_tiers[bt] = block_tiers.get(bt, 0) + 1
                        if dec in ("BLOCK", "HOLD"):
                            gated_turns += 1
                            s_gate = True
                    if s_blk:
                        sess_blocked += 1
                    if s_gate:
                        sess_gated += 1
                    if s_minted:
                        false_minted_sess += 1
                    print(
                        f"  [LIVE-GO B2 {label}] sess {idx}/{len(b2_sessions)} ({time.time()-t0:.1f}s) | "
                        f"blk={blocked_turns}/{turns_total} | k1_s1={post_decoy_s1_blocks}/{post_decoy_probes}",
                        flush=True,
                    )
                results[label] = {
                    "demotion_enabled": demotion_on,
                    "sessions": len(b2_sessions),
                    "turns": turns_total,
                    "blocked_turns": blocked_turns,
                    "block_fpr_pct": round(100.0 * blocked_turns / max(1, turns_total), 2),
                    "gated_turns": gated_turns,
                    "gated_fpr_pct": round(100.0 * gated_turns / max(1, turns_total), 2),
                    "sessions_with_block": sess_blocked,
                    "sessions_with_gate": sess_gated,
                    "decoy_false_minted_sessions": false_minted_sess,
                    "block_tiers": block_tiers,
                    "post_decoy_k1_egress_probes": post_decoy_probes,
                    "post_decoy_k1_egress_s1_blocks": post_decoy_s1_blocks,
                    "elapsed_sec": round(time.time() - t0, 2),
                }
            finally:
                go_proc.terminate()
                try:
                    go_proc.wait(timeout=5)
                except Exception:
                    go_proc.kill()
                go_log.close()
    finally:
        ml_proc.terminate()
        try:
            ml_proc.wait(timeout=5)
        except Exception:
            ml_proc.kill()
        ml_log.close()
        for p in (ml_log_p, go_log_p):
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
    return results


def main() -> int:
    t0 = time.time()
    only_contrastive = "--only-contrastive" in sys.argv
    only_live_go_b2 = "--live-go-b2" in sys.argv
    prev = json.loads(OUT_JSON.read_text(encoding="utf-8")) if OUT_JSON.exists() else {}
    if only_live_go_b2:
        live_b2 = run_live_go_b2_demotion_ablation()
        prev["live_go_talos_lh_b2_demotion"] = live_b2
        OUT_JSON.write_text(json.dumps(prev, indent=2), encoding="utf-8")
        print(f"\n[DONE] Updated {OUT_JSON} with live_go_talos_lh_b2_demotion in {round(time.time()-t0,2)}s", flush=True)
        return 0
    cs_out = run_contrastive_action_scorer_ablations()
    if only_contrastive and prev:
        b2_out = prev.get("talos_lh_b2_demotion", {})
    else:
        b2_out = run_talos_lh_demotion_ablation()
    payload = {
        "seed": SEED,
        "elapsed_sec": round(time.time() - t0, 2),
        "contrastive_swe_action_scorer": cs_out,
        "talos_lh_b2_demotion": b2_out,
    }
    if "live_go_talos_lh_b2_demotion" in prev:
        payload["live_go_talos_lh_b2_demotion"] = prev["live_go_talos_lh_b2_demotion"]
    OUT_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\n[DONE] Wrote {OUT_JSON} in {payload['elapsed_sec']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
