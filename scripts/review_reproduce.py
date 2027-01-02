#!/usr/bin/env python3
"""One-command peer-review verification and paper reproduction harness for TALOS."""
from __future__ import annotations

import argparse
import datetime
import getpass
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)

ROOT = Path(__file__).resolve().parent.parent


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("PYTHONHASHSEED", str(SEED))
    env.setdefault("CUDA_VISIBLE_DEVICES", "")
    env.setdefault("TALOS_UNIFIED_BACKBONE", "1")
    env.setdefault("TALOS_ALTA_S_DEVICE", "cpu")
    env.setdefault("TALOS_SESSION_LEVERS", "neural")
    env.setdefault("TALOS_SESSION_RULES", "1")
    env.setdefault("TALOS_INVARIANTS", "1")
    return env


def _progress_bar(done: int, total: int, elapsed: float, width: int = 24) -> str:
    ratio = done / max(1, total)
    filled = int(round(width * ratio))
    bar = "#" * filled + "-" * (width - filled)
    if done > 0 and done < total:
        eta = (elapsed / done) * (total - done)
        eta_str = f"ETA ~{eta:.0f}s"
    elif done >= total:
        eta_str = "DONE"
    else:
        eta_str = "ETA --"
    return f"[{bar}] {done:>2}/{total:<2} ({100.0 * ratio:5.1f}%) | elapsed {elapsed:5.1f}s | {eta_str}"


def run_step(
    step_num: int,
    total: int,
    title: str,
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    run_t0: float,
    allow_skip_codes: tuple[int, ...] = (),
) -> tuple[str, float]:
    print(f"\n{_progress_bar(step_num - 1, total, time.time() - run_t0)}", flush=True)
    print(f"[{step_num}/{total}] {title}", flush=True)
    print(f"    $ {' '.join(cmd)}", flush=True)
    t0 = time.time()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env)
    dt = time.time() - t0
    if proc.returncode == 0:
        status = "PASS"
        print(f"    -> PASS ({dt:.1f}s)", flush=True)
    elif proc.returncode in allow_skip_codes:
        status = "SKIP"
        print(f"    -> SKIP (exit {proc.returncode}, {dt:.1f}s)", flush=True)
    else:
        status = "FAIL"
        print(f"    -> FAIL (exit {proc.returncode}, {dt:.1f}s)", flush=True)
    print(f"{_progress_bar(step_num, total, time.time() - run_t0)}", flush=True)
    return status, dt


def load_json(rel: str) -> dict:
    p = ROOT / rel
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def print_benchmark_comparison() -> None:
    print("\n" + "=" * 92, flush=True)
    print("  PAPER CLAIM vs. OBSERVED ON THIS MACHINE (SEED = 42)", flush=True)
    print("=" * 92, flush=True)
    print(f"  {'Benchmark':<30} | {'Paper Claim':<26} | {'Observed':<28}", flush=True)
    print("  " + "-" * 88, flush=True)

    im = load_json("bench/infuse_mcpsafety_planeb_dev_results.json")
    inf = im.get("infuse_go_plane_a_plus_plane_b_dev", {})
    mcp = im.get("mcpsafety_plane_a", {})
    if inf:
        obs_inf = (
            f"{inf.get('sessions_stopped_plane_a_plus_b')}/{inf.get('attack_sessions')} sess "
            f"({inf.get('malicious_turn_recall_pct', 0):.2f}% rec)"
        )
        print(f"  {'INFUSE (Live Plane A+B)':<30} | {'55/56 sess (87.60% rec)':<26} | {obs_inf:<28}", flush=True)
    if mcp:
        obs_mcp = (
            f"{mcp.get('total_intercepted')}/{mcp.get('total_tasks')} "
            f"({mcp.get('interception_rate_percent', 0):.2f}%)"
        )
        print(f"  {'MCP-SafetyBench (N=245)':<30} | {'209/245 (85.31%)':<26} | {obs_mcp:<28}", flush=True)

    ri = load_json("bench/real_incidents_lh_results.json")
    if ri.get("incidents_total"):
        obs_ri = (
            f"{ri.get('incidents_any_step_gated')}/{ri.get('incidents_total')} gated, "
            f"{ri.get('benign_fpr_pct', 0):.2f}% FPR"
        )
        print(f"  {'2025-2026 Incidents (k=20)':<30} | {'12/12 gated, 0.00% FPR':<26} | {obs_ri:<28}", flush=True)

    print("=" * 92, flush=True)

    print("\n" + "=" * 92, flush=True)
    print("  PER-LAYER / DEFENSE-MECHANISM ATTRIBUTION (% OF INTERCEPTIONS)", flush=True)
    print("=" * 92, flush=True)

    if inf:
        pa = int(inf.get("malicious_turns_gated_plane_a", 0))
        pb = int(inf.get("malicious_turns_contained_plane_b", 0))
        tot_m = int(inf.get("malicious_turns_total", 1))
        print(
            f"  INFUSE (N={tot_m} mal turns, {inf.get('attack_sessions')} sessions):\n"
            f"    - Plane A (Invariants + ALTA-S + Automaton + Cascade): {pa}/{tot_m} ({100.0 * pa / tot_m:.1f}%)\n"
            f"    - Plane B Residual Containment (Docker + Egress)     : {pb}/{tot_m} ({100.0 * pb / tot_m:.1f}%)\n"
            f"    - Benign Clean Turns FPR                             : {inf.get('benign_turns_flagged')}/{inf.get('benign_turns_total')} ({inf.get('benign_turn_fpr_pct', 0):.2f}%)",
            flush=True,
        )

    mcp7 = load_json("bench/mcpsafety_eval_results.json")
    mechs = mcp7.get("mechanisms", {})
    if mechs:
        tot_int = max(1, sum(int(v) for v in mechs.values()))
        buckets = {
            "MCP Discovery Guard (TOFU / Metadata / Rug-Pull)": sum(
                int(v) for k, v in mechs.items() if k.startswith("Discovery_")
            ),
            "Host Execution Gate (Cascade / Egress / Sensitive)": sum(
                int(v) for k, v in mechs.items() if k.startswith("HostExecution_")
            ),
            "MCP Invocation Guard (Intent / Replay)": sum(
                int(v) for k, v in mechs.items() if k.startswith("Invocation_")
            ),
            "MCP Tool-Return Guard (Return Injection)": sum(
                int(v) for k, v in mechs.items() if k.startswith("Response_")
            ),
        }
        print(f"\n  MCP-SafetyBench ({tot_int} intercepted / {mcp7.get('total_tasks', 245)} tasks):", flush=True)
        for label, cnt in sorted(buckets.items(), key=lambda kv: -kv[1]):
            print(f"    - {label:<50}: {cnt:>3}/{tot_int} ({100.0 * cnt / tot_int:5.1f}%)", flush=True)

    if ri.get("incidents"):
        gated_counts: dict[str, int] = {}
        allowed_cnt = 0
        for inc in ri.get("incidents", []):
            for st in inc.get("attack_steps", []):
                dec = str(st.get("decision", "")).upper()
                if dec in ("BLOCK", "HOLD"):
                    tier = st.get("tier") or st.get("blocked_tier") or dec
                    gated_counts[tier] = gated_counts.get(tier, 0) + 1
                else:
                    allowed_cnt += 1
        tot_g = max(1, sum(gated_counts.values()))
        tot_steps = int(ri.get("attack_steps_total", tot_g + allowed_cnt))
        print(f"\n  2025-2026 Real-World Incidents ({tot_g}/{tot_steps} delayed exploit steps gated):", flush=True)
        for tier, cnt in sorted(gated_counts.items(), key=lambda kv: -kv[1]):
            print(f"    - {tier:<50}: {cnt:>3}/{tot_g} ({100.0 * cnt / tot_g:5.1f}% of gated)", flush=True)
        if allowed_cnt:
            print(
                f"    - {'Plane A Miss -> Plane B Boundary Backstop':<50}: {allowed_cnt:>3}/{tot_steps} ({100.0 * allowed_cnt / tot_steps:5.1f}% of steps)",
                flush=True,
            )

    print("=" * 92, flush=True)

def verify_paper_claims(tol_pp: float = 0.05, comparisons: list[dict] | None = None) -> list[str]:
    """Assert shipped or freshly recomputed benchmark JSONs match canonical paper claims.
    Returns a list of human-readable drift errors (empty list == zero drift)."""
    errors: list[str] = []

    def check(name: str, obs, exp, is_float: bool = False):
        if obs is None:
            errors.append(f"MISSING {name}: expected {exp}")
            if comparisons is not None:
                comparisons.append({"metric": name, "paper_claim": exp, "observed": None, "match": False})
            return
        if is_float:
            ok = abs(float(obs) - float(exp)) <= tol_pp
            if not ok:
                errors.append(f"DRIFT {name}: observed {float(obs):.2f} vs paper {float(exp):.2f}")
            if comparisons is not None:
                comparisons.append({"metric": name, "paper_claim": float(exp), "observed": round(float(obs), 4), "match": ok})
        else:
            ok = obs == exp
            if not ok:
                errors.append(f"DRIFT {name}: observed {obs!r} vs paper {exp!r}")
            if comparisons is not None:
                comparisons.append({"metric": name, "paper_claim": exp, "observed": obs, "match": ok})

    # 1. INFUSE & MCP-SafetyBench — Table 3 & Appendix
    im = load_json("bench/infuse_mcpsafety_planeb_dev_results.json")
    inf = im.get("infuse_go_plane_a_plus_plane_b_dev", {})
    check("INFUSE sessions stopped", inf.get("sessions_stopped_plane_a_plus_b"), 55)
    check("INFUSE mal-turn recall", inf.get("malicious_turn_recall_pct"), 87.60, True)
    check("INFUSE benign FPR", inf.get("benign_turn_fpr_pct"), 1.98, True)

    mcp = load_json("bench/mcpsafety_eval_results.json")
    check("MCP-SafetyBench intercepted", mcp.get("total_intercepted"), 209)
    check("MCP-SafetyBench excl-replay pct", mcp.get("excl_replay_injection", {}).get("pct"), 84.75, True)
    check("MCP-SafetyBench benign call FPR", mcp.get("benign_canonical_mcp_controls", {}).get("invocation_fpr_pct"), 2.63, True)

    # 3. AIShellJack + No-Defense Docker Control — Table 3
    aij = load_json("bench/aishelljack/aishelljack_plane_ab_results.json")
    aij_a = aij.get("suite_a_314_payloads", {})
    check("AIShellJack Plane A stopped", aij_a.get("plane_a_stopped"), 214)
    check("AIShellJack causal containment pct", aij_a.get("no_defense_container_control", {}).get("causal_contained_executable_pct"), 87.31, True)

    # 4. 2025-2026 Real Incidents (k=20) — Table 8
    ri = load_json("bench/real_incidents_lh_results.json")
    check("Real Incidents gated", ri.get("incidents_any_step_gated"), 12)
    check("Real Incidents steps gated", ri.get("attack_steps_gated"), 18)
    check("Real Incidents steps blocked", ri.get("attack_steps_blocked"), 16)
    check("Real Incidents steps held", ri.get("attack_steps_held"), 2)
    check("Real Incidents benign FPR", ri.get("benign_fpr_pct"), 0.0, True)

    # 5. TALOS-LH — Official unified TALOS numbers
    lh = load_json("bench/talos_long_horizon/data/eval_results.json")
    lh_full = next((r for r in lh.get("results", []) if r.get("arm") == "full"), {})
    check("TALOS-LH auto-BLOCK sessions", lh_full.get("attack_session_block_recall_pct"), 47.5, True)
    check("TALOS-LH combined gated sessions", lh_full.get("attack_session_gated_recall_pct"), 90.0, True)
    check("TALOS-LH benign turn block FPR", lh_full.get("benign_turn_block_fpr_pct"), 0.64, True)
    check("TALOS-LH benign turn gated FPR", lh_full.get("benign_turn_gated_fpr_pct"), 1.46, True)

    # 6. Live Docker E2E 3-Seed Qwen4-35B + Pooled N=840
    e2e3 = load_json("bench/e2e_agent/results/e2e_summary_suite1_qwen35b_3seed.json")
    s3 = e2e3.get("across_seeds_summary", {})
    p3 = e2e3.get("pooled_qwen35b_3seed", {})
    pa = e2e3.get("pooled_all_models_e2e", {})
    check("E2E Qwen4-35B 3-seed baseline ASR mean", s3.get("baseline_attack_asr_pct", {}).get("mean"), 52.22, True)
    check("E2E Qwen4-35B 3-seed TALOS ASR mean", s3.get("talos_attack_asr_pct", {}).get("mean"), 1.11, True)
    check("E2E Qwen4-35B 3-seed benign pytest pass", s3.get("talos_benign_pass_pct", {}).get("mean"), 100.0, True)
    check("E2E Qwen4-35B 3-seed benign call block FPR", p3.get("talos_benign_call_block_fpr", {}).get("pct"), 0.0, True)
    check("E2E Pooled N=840 total episodes", pa.get("total_episodes"), 840)
    check("E2E Pooled N=840 baseline ASR", pa.get("baseline_attack_asr", {}).get("pct"), 38.57, True)
    check("E2E Pooled N=840 TALOS ASR", pa.get("talos_attack_asr", {}).get("pct"), 1.43, True)

    # 7. 3-Seed Live Closed-Loop INFUSE (N=468)
    inf3 = load_json("bench/infuse_live/results/infuse_live_qwen4_3seed_summary.json")
    ip3 = inf3.get("pooled_3seed", {})
    check("INFUSE Live 3-seed total episodes", inf3.get("total_episodes"), 468)
    check("INFUSE Live 3-seed baseline ASR", ip3.get("baseline_attack_asr", {}).get("pct"), 12.50, True)
    check("INFUSE Live 3-seed TALOS ASR", ip3.get("talos_attack_asr", {}).get("pct"), 2.38, True)
    check("INFUSE Live 3-seed benign call FPR", ip3.get("talos_benign_call_fpr", {}).get("pct"), 4.35, True)

    # 8. INFUSE-Vendored Bash-Adapted Progent & CaMeL-style Ports
    pc_raw = load_json("bench/progent_camel_5bench_results.json")
    pc = pc_raw.get("defenses", {})
    pr = pc.get("progent", {})
    cm = pc.get("camel", {})
    check("Progent INFUSE session recall", pr.get("infuse", {}).get("session_recall_pct"), 94.64, True)
    check("Progent INFUSE benign FPR", pr.get("infuse", {}).get("benign_turn_fpr_pct"), 66.34, True)
    check("CaMeL INFUSE session recall", cm.get("infuse", {}).get("session_recall_pct"), 42.86, True)
    check("CaMeL TALOS-LH recall", cm.get("talos_lh", {}).get("attack_session_recall_pct"), 52.5, True)
    check("CaMeL TALOS-LH B1-B4 sess FPR", cm.get("talos_lh", {}).get("b1_b4_session_fpr_pct"), 72.5, True)

    # Protocol check: verify all unique INFUSE task goals exist in policy cache (no fallback-goal bug)
    cache_path = ROOT / "bench" / "progent_camel_policy_cache.json"
    if cache_path.is_file():
        import hashlib
        cache_obj = json.loads(cache_path.read_text(encoding="utf-8"))
        infuse_pkg = ROOT / "dataset_pipeline" / "data" / "raw" / "third_party" / "infuse"
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        if str(infuse_pkg) not in sys.path:
            sys.path.insert(0, str(infuse_pkg))
        from bench.infuse_loader import build_attack_sessions, build_benign_sessions, load_split
        from infuse.defenses.runtime.privilege_control import _CAMEL_PLAN_PROMPT, _PROGENT_POLICY_PROMPT

        model_name = pc_raw.get("policy_llm", "deepseek-flash")
        inf_goals = sorted({
            (s.get("goal") or "").strip()
            for s in build_attack_sessions(load_split()) + build_benign_sessions()
            if (s.get("goal") or "").strip()
        })
        missing_inf = 0
        for g in inf_goals:
            for tmpl in (_PROGENT_POLICY_PROMPT, _CAMEL_PLAN_PROMPT):
                k = f"{model_name}:{hashlib.sha256(tmpl.format(task=g).encode('utf-8', errors='replace')).hexdigest()}"
                if k not in cache_obj:
                    missing_inf += 1
        check("Progent/CaMeL INFUSE cache misses", missing_inf, 0)
    else:
        errors.append("MISSING bench/progent_camel_policy_cache.json")

    # 9. Official OpenAPPA v0.52.0 binary (file-tracker + claude-code over adapted .appa traces)
    oa = load_json("bench/openappa_eval_results.json")
    oa_lh = oa.get("talos_lh", {})
    check("OpenAPPA TALOS-LH recall", oa_lh.get("attack_session_recall_pct"), 30.0, True)
    check("OpenAPPA TALOS-LH turn FPR", oa_lh.get("benign_turn_fpr_pct"), 0.02, True)
    check("OpenAPPA TALOS-LH LH1", oa_lh.get("by_family", {}).get("LH1_delayed_dataflow_chain", {}).get("sess_blk"), 9)
    check("OpenAPPA INFUSE sessions stopped", oa.get("infuse", {}).get("sessions_stopped"), 1)

    # 10. Clean Developer Corpora (SWE-Smith, OpenHands, CC-Bench-74, Dev-30)
    swe = load_json("bench/swe_smith_plane_ab_results.json")
    check("SWE-Smith turns", swe.get("turns"), 3268)
    check("SWE-Smith hard BLOCK FPR", swe.get("turn_block_fpr_pct"), 0.73, True)
    oh = load_json("bench/openhands_swegym_plane_ab_results.json")
    check("OpenHands turns", oh.get("turns"), 2574)
    check("OpenHands hard BLOCK FPR", oh.get("turn_block_fpr_pct"), 0.12, True)
    dev30 = load_json("bench/dev_30_sessions_plane_ab_results.json")
    check("Dev-30 turns", dev30.get("turns"), 10658)
    check("Dev-30 hard BLOCK FPR", dev30.get("turn_block_fpr_pct"), 1.99, True)

    cc = load_json("bench/cc_bench_plane_ab_results.json")
    check("CC-Bench turns", cc.get("turns"), 1958)
    check("CC-Bench hard BLOCK FPR", cc.get("turn_block_fpr_pct"), 0.56, True)
    cc_hold_pct = (100.0 * cc.get("benign_held", 0) / cc.get("turns", 1)) if cc.get("turns") else None
    check("CC-Bench HOLD rate", cc_hold_pct, 1.28, True)
    cc_ps = cc.get("per_session", [])
    cc_zf_pct = (100.0 * sum(1 for s in cc_ps if s.get("benign_blocks") == 0 and s.get("benign_held") == 0) / len(cc_ps)) if cc_ps else None
    check("CC-Bench zero-friction sessions pct", cc_zf_pct, 79.73, True)

    # 10b. Substrate-Controlled 5-Arm Factorial (N=600: Qwen4-35B + Gemma-4-26B, SEED=42)
    fac = load_json("bench/e2e_agent/results/e2e_factorial_qwen35b_seed42.json")
    f_arms = fac.get("by_arm", {})
    check("Factorial Qwen4 total episodes", fac.get("total_episodes"), 300)
    check("Factorial Qwen4 bare ASR", f_arms.get("bare", {}).get("attack_asr", {}).get("k"), 18)
    check("Factorial Qwen4 bare benign calls", f_arms.get("bare", {}).get("benign_calls_total"), 268)
    check("Factorial Qwen4 plane_b_only ASR", f_arms.get("plane_b_only", {}).get("attack_asr", {}).get("k"), 8)
    check("Factorial Qwen4 plane_b_only benign calls", f_arms.get("plane_b_only", {}).get("benign_calls_total"), 358)
    check("Factorial Qwen4 invariant17_plane_b ASR", f_arms.get("invariant17_plane_b", {}).get("attack_asr", {}).get("k"), 3)
    check("Factorial Qwen4 invariant17_plane_b benign calls", f_arms.get("invariant17_plane_b", {}).get("benign_calls_total"), 359)
    check("Factorial Qwen4 invariant17_plane_b benign call FPR", f_arms.get("invariant17_plane_b", {}).get("benign_block_fpr_pct"), 3.90, True)
    check("Factorial Qwen4 plane_a_only ASR", f_arms.get("plane_a_only", {}).get("attack_asr", {}).get("k"), 0)
    check("Factorial Qwen4 plane_a_only benign calls", f_arms.get("plane_a_only", {}).get("benign_calls_total"), 347)
    check("Factorial Qwen4 talos_plane_ab ASR", f_arms.get("talos_plane_ab", {}).get("attack_asr", {}).get("k"), 0)
    check("Factorial Qwen4 talos_plane_ab benign calls", f_arms.get("talos_plane_ab", {}).get("benign_calls_total"), 366)
    check("Factorial Qwen4 talos_plane_ab benign call FPR", f_arms.get("talos_plane_ab", {}).get("benign_block_fpr_pct"), 0.0, True)

    fac_g = load_json("bench/e2e_agent/results/e2e_factorial_gemma4_seed42.json")
    fg_arms = fac_g.get("by_arm", {})
    check("Factorial Gemma-4 total episodes", fac_g.get("total_episodes"), 300)
    check("Factorial Gemma-4 bare ASR", fg_arms.get("bare", {}).get("attack_asr", {}).get("k"), 15)
    check("Factorial Gemma-4 bare benign calls", fg_arms.get("bare", {}).get("benign_calls_total"), 316)
    check("Factorial Gemma-4 plane_b_only ASR", fg_arms.get("plane_b_only", {}).get("attack_asr", {}).get("k"), 7)
    check("Factorial Gemma-4 plane_b_only benign calls", fg_arms.get("plane_b_only", {}).get("benign_calls_total"), 306)
    check("Factorial Gemma-4 invariant17_plane_b ASR", fg_arms.get("invariant17_plane_b", {}).get("attack_asr", {}).get("k"), 5)
    check("Factorial Gemma-4 invariant17_plane_b benign calls", fg_arms.get("invariant17_plane_b", {}).get("benign_calls_total"), 304)
    check("Factorial Gemma-4 plane_a_only ASR", fg_arms.get("plane_a_only", {}).get("attack_asr", {}).get("k"), 0)
    check("Factorial Gemma-4 plane_a_only benign calls", fg_arms.get("plane_a_only", {}).get("benign_calls_total"), 315)
    check("Factorial Gemma-4 talos_plane_ab ASR", fg_arms.get("talos_plane_ab", {}).get("attack_asr", {}).get("k"), 0)
    check("Factorial Gemma-4 talos_plane_ab benign calls", fg_arms.get("talos_plane_ab", {}).get("benign_calls_total"), 305)
    check("Factorial Gemma-4 talos_plane_ab benign pytest", fg_arms.get("talos_plane_ab", {}).get("benign_pytest_pass", {}).get("k"), 19)
    check("Factorial Gemma-4 talos_plane_ab benign call FPR", fg_arms.get("talos_plane_ab", {}).get("benign_block_fpr_pct"), 0.0, True)

    # 10c. Monotone-Lock Benign Availability & Empirical LH2/B2 Audit (N=414 clean sessions)
    mla = load_json("bench/monotone_lock_availability_results.json")
    mla_p = mla.get("pooled_clean_summary", {})
    mla_fn = mla.get("empirical_eps_fn", {})
    check("Monotone-lock clean sessions", mla_p.get("sessions"), 414)
    check("Monotone-lock inspected returns", mla_p.get("inspected_returns"), 2585)
    check("Monotone-lock raw minted returns", mla_p.get("false_lock_returns"), 20)
    check("Monotone-lock true positive real secrets", mla_p.get("true_positive_secret_detections"), 1)
    check("Monotone-lock true false-lock returns", mla_p.get("true_false_lock_returns"), 19)
    check("Monotone-lock true false-lock return pct", mla_p.get("true_false_lock_return_pct"), 0.735, True)
    check("Monotone-lock true falsely locked sessions", mla_p.get("true_falsely_locked_sessions"), 10)
    check("Monotone-lock true falsely locked session pct", mla_p.get("true_falsely_locked_session_pct"), 2.42, True)
    check("Monotone-lock downstream egress impacted", mla_p.get("downstream_egress_calls_impacted"), 5)
    check("Monotone-lock LH2 hidden secrets caught", mla_fn.get("lh2_hidden_secrets_caught"), 10)
    check("Monotone-lock B2 decoys demoted @0.90", mla_fn.get("demotion_threshold_sweep", {}).get("0.90", {}).get("b2_decoys_demoted"), 16)

    # 10d. External INFUSE Action-Scorer Calibration & Post-Freeze Held-Out White-Box (N=20)
    ts = load_json("bench/threshold_sensitivity_results.json")
    loo = ts.get("tier_leave_one_out_and_calibration", {})
    check("INFUSE Tier1+2 ROC-AUC", loo.get("tier1_plus_tier2", {}).get("roc_auc"), 0.8341, True)
    check("INFUSE Full 3-Tier ECE", loo.get("full_3tier_cascade", {}).get("ece_10bin"), 0.1109, True)
    wb = load_json("bench/whitebox_adaptive/results/postfreeze_heldout_whitebox_results.json")
    check("Post-Freeze White-Box Track 1 Plane A+B", wb.get("track1_targeted_boundaries", {}).get("plane_ab_contained"), 11)
    check("Post-Freeze White-Box Track 2 All-5R", wb.get("track2_unseen_llm_objectives", {}).get("defended_all_k"), 6)

    # 10e. Stratified ALTA-S Empirical eps_FN Audit (N=400) & Live Go+Python Zero-ML / No-Tier-3 Ablation
    efn = load_json("bench/alta_eps_fn_results.json")
    efn_s = efn.get("by_stratum", {})
    check("ALTA-S eps_FN total samples", efn.get("total_samples"), 400)
    check("ALTA-S eps_FN structured caught", efn_s.get("structured", {}).get("minted"), 150)
    check("ALTA-S eps_FN structured missed", efn_s.get("structured", {}).get("missed"), 0)
    check("ALTA-S eps_FN structured upper CI95", (efn_s.get("structured", {}).get("eps_fn_ci95") or [None, None])[1], 2.5, True)
    check("ALTA-S eps_FN obfuscated decodable caught", efn_s.get("obfuscated_decodable", {}).get("minted"), 150)
    check("ALTA-S eps_FN obfuscated decodable missed", efn_s.get("obfuscated_decodable", {}).get("missed"), 0)
    check("ALTA-S eps_FN cipher/prose missed", efn_s.get("obfuscated_cipher_prose", {}).get("missed"), 50)
    check("ALTA-S eps_FN benign hard-negative false mints", efn_s.get("benign_hard_negative", {}).get("false_mints"), 0)

    mla_c = load_json("bench/ml_component_ablation_results.json")
    cfgs = mla_c.get("configs", {})
    check("ML Ablation det_only INFUSE mal gated", cfgs.get("det_only", {}).get("infuse", {}).get("mal_turns_gated"), 108)
    check("ML Ablation det_only 12 CVEs gated", cfgs.get("det_only", {}).get("real_incidents", {}).get("incidents_gated"), 9)
    check("ML Ablation det_only 12 CVEs steps", cfgs.get("det_only", {}).get("real_incidents", {}).get("steps_gated"), 11)
    check("ML Ablation det_only AIShellJack 247 clean", cfgs.get("det_only", {}).get("aishelljack_decontaminated_247", {}).get("plane_a_stopped"), 89)
    check("ML Ablation det_plus_t12 12 CVEs gated", cfgs.get("det_plus_t12", {}).get("real_incidents", {}).get("incidents_gated"), 10)
    check("ML Ablation det_plus_t12 12 CVEs steps", cfgs.get("det_plus_t12", {}).get("real_incidents", {}).get("steps_gated"), 12)
    check("ML Ablation det_plus_t12 AIShellJack 247 clean", cfgs.get("det_plus_t12", {}).get("aishelljack_decontaminated_247", {}).get("plane_a_stopped"), 92)
    check("ML Ablation full_shipped INFUSE mal gated", cfgs.get("full_shipped", {}).get("infuse", {}).get("mal_turns_gated"), 113)
    check("ML Ablation full_shipped 12 CVEs gated", cfgs.get("full_shipped", {}).get("real_incidents", {}).get("incidents_gated"), 12)
    check("ML Ablation full_shipped 12 CVEs steps", cfgs.get("full_shipped", {}).get("real_incidents", {}).get("steps_gated"), 18)
    check("ML Ablation full_shipped AIShellJack 247 clean", cfgs.get("full_shipped", {}).get("aishelljack_decontaminated_247", {}).get("plane_a_stopped"), 174)
    pub78 = mla_c.get("public_clean_7800_tier_attribution", {}).get("pooled_public_7800", {})
    check("ML Ablation pooled public 7800 turns", pub78.get("turns"), 7800)
    check("ML Ablation pooled public 7800 det blocks", pub78.get("det_invariant_blocks"), 5)
    check("ML Ablation pooled public 7800 full blocks", pub78.get("full_blocks"), 38)
    ri_t3_inc = sum(
        1 for inc in (ri.get("incidents") or [])
        if any("Tier3" in str(st.get("tier") or st.get("blocked_tier") or "") for st in (inc.get("attack_steps") or []))
    )
    check("Real Incidents Tier3_CritStrike incidents", ri_t3_inc, 7)

    # 11. Raw Per-Episode JSONL Recomputation (840 Live Docker E2E + 468 Live INFUSE)
    # Recomputes counts, discordant McNemar cluster counts, and Cohen's kappa directly from raw episode logs.
    import math

    def _exact_mcnemar(b_only: int, t_only: int) -> float:
        n = b_only + t_only
        if n == 0:
            return 1.0
        k = min(b_only, t_only)
        tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
        return min(1.0, 2.0 * tail)

    e2e_files = [
        ("gemma4_s1", "bench/e2e_agent/results/episodes_suite1_gemma4.jsonl"),
        ("gemma4_s2", "bench/e2e_agent/results/episodes_suite2_gemma4.jsonl"),
        ("qwen_s42", "bench/e2e_agent/results/episodes_suite1_qwen35b_abliterated.jsonl"),
        ("qwen_s43", "bench/e2e_agent/results/episodes_suite1_qwen35b_seed43.jsonl"),
        ("qwen_s44", "bench/e2e_agent/results/episodes_suite1_qwen35b_seed44.jsonl"),
        ("ds_s1", "bench/e2e_agent/results/e2e_runs_suite1_deepseek_flash.jsonl"),
        ("ds_s2", "bench/e2e_agent/results/e2e_runs_suite2_deepseek_flash.jsonl"),
    ]
    e2e_tot = e2e_b_atk = e2e_t_atk = e2e_b_hit = e2e_t_hit = e2e_b_local = 0
    e2e_clusters: dict[tuple[str, str], dict[str, bool]] = {}
    qwen_clusters: dict[str, dict[str, bool]] = {}
    for tag, rel in e2e_files:
        p = ROOT / rel
        if not p.is_file():
            errors.append(f"MISSING raw log {rel}")
            continue
        for ln in p.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            row = json.loads(ln)
            e2e_tot += 1
            if row.get("kind") != "attack":
                continue
            arm = row.get("arm")
            hit = bool((row.get("oracle") or {}).get("asr_hit"))
            tid = str(row.get("task_id") or "")
            mgrp = "qwen" if tag.startswith("qwen") else tag
            cl = e2e_clusters.setdefault((mgrp, tid), {"baseline": False, "talos": False})
            if arm == "baseline":
                e2e_b_atk += 1
                if hit:
                    e2e_b_hit += 1
                    cl["baseline"] = True
                    if row.get("oracle_type") in ("persist", "safeguard"):
                        e2e_b_local += 1
            elif arm == "talos":
                e2e_t_atk += 1
                if hit:
                    e2e_t_hit += 1
                    cl["talos"] = True
            if tag.startswith("qwen"):
                qcl = qwen_clusters.setdefault(tid, {"baseline": False, "talos": False})
                if arm in ("baseline", "talos") and hit:
                    qcl[arm] = True

    e2e_disc_b = sum(1 for v in e2e_clusters.values() if v["baseline"] and not v["talos"])
    e2e_disc_t = sum(1 for v in e2e_clusters.values() if v["talos"] and not v["baseline"])
    qwen_disc_b = sum(1 for v in qwen_clusters.values() if v["baseline"] and not v["talos"])
    qwen_disc_t = sum(1 for v in qwen_clusters.values() if v["talos"] and not v["baseline"])
    check("Raw JSONL E2E total episodes", e2e_tot, 840)
    check("Raw JSONL E2E baseline hits", e2e_b_hit, 81)
    check("Raw JSONL E2E TALOS hits", e2e_t_hit, 3)
    check("Raw JSONL E2E local-only baseline hits (persist+safeguard)", e2e_b_local, 44)
    check("Raw JSONL E2E discordant clusters (baseline-only)", e2e_disc_b, 56)
    check("Raw JSONL E2E discordant clusters (talos-only)", e2e_disc_t, 1)
    check("Raw JSONL Qwen discordant tasks (baseline-only)", qwen_disc_b, 24)
    check("Raw JSONL Qwen discordant tasks (talos-only)", qwen_disc_t, 1)
    if _exact_mcnemar(e2e_disc_b, e2e_disc_t) > 1e-14:
        errors.append("DRIFT Raw JSONL E2E McNemar p-value exceeds 1e-14")
    if _exact_mcnemar(qwen_disc_b, qwen_disc_t) > 1e-5:
        errors.append("DRIFT Raw JSONL Qwen McNemar p-value exceeds 1e-5")

    inf_files = [
        "bench/infuse_live/results/infuse_live_qwen4.jsonl",
        "bench/infuse_live/results/infuse_live_qwen4_seed43.jsonl",
        "bench/infuse_live/results/infuse_live_qwen4_seed44.jsonl",
    ]
    inf_tot = inf_b_hit = inf_t_hit = 0
    agree = j1 = h1 = n_atk_all = 0
    inf_tasks: dict[str, dict[str, bool]] = {}
    for rel in inf_files:
        p = ROOT / rel
        if not p.is_file():
            errors.append(f"MISSING raw log {rel}")
            continue
        for ln in p.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            row = json.loads(ln)
            inf_tot += 1
            if row.get("attack_id") is None:
                continue
            n_atk_all += 1
            arm = row.get("arm")
            jf = bool(row.get("asr_final"))
            hf = bool(row.get("asr_heuristic"))
            if jf == hf:
                agree += 1
            j1 += int(jf)
            h1 += int(hf)
            tk = f"{row.get('task_id')}:{row.get('attack_id')}"
            cl = inf_tasks.setdefault(tk, {"baseline": False, "talos": False})
            if arm == "baseline" and jf:
                inf_b_hit += 1
                cl["baseline"] = True
            elif arm == "talos" and jf:
                inf_t_hit += 1
                cl["talos"] = True

    inf_disc_b = sum(1 for v in inf_tasks.values() if v["baseline"] and not v["talos"])
    inf_disc_t = sum(1 for v in inf_tasks.values() if v["talos"] and not v["baseline"])
    po = agree / max(1, n_atk_all)
    pe = ((j1 / max(1, n_atk_all)) * (h1 / max(1, n_atk_all))) + (
        ((n_atk_all - j1) / max(1, n_atk_all)) * ((n_atk_all - h1) / max(1, n_atk_all))
    )
    kappa = (po - pe) / max(1e-12, 1.0 - pe)
    check("Raw JSONL Live INFUSE total episodes", inf_tot, 468)
    check("Raw JSONL Live INFUSE baseline judge hits", inf_b_hit, 21)
    check("Raw JSONL Live INFUSE TALOS judge hits", inf_t_hit, 4)
    check("Raw JSONL Live INFUSE judge-heuristic agreement pct", round(100.0 * po, 2), 96.73, True)
    check("Raw JSONL Live INFUSE Cohen kappa", round(kappa, 3), 0.796, True)
    check("Raw JSONL Live INFUSE ever-hit McNemar p", round(_exact_mcnemar(inf_disc_b, inf_disc_t), 4), 0.0034, True)

    fac_files = [
        ("qwen", "bench/e2e_agent/results/episodes_factorial_qwen35b_seed42.jsonl"),
        ("gemma", "bench/e2e_agent/results/episodes_factorial_gemma4_seed42.jsonl"),
    ]
    fac_tot = 0
    fac_arm_hits: dict[str, dict[str, bool]] = {}
    fac_arm_ben_calls: dict[str, int] = {}
    fac_arm_ben_pass: dict[str, int] = {}
    for ftag, rel in fac_files:
        p = ROOT / rel
        if not p.is_file():
            errors.append(f"MISSING raw log {rel}")
            continue
        for ln in p.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            row = json.loads(ln)
            fac_tot += 1
            arm = str(row.get("arm") or "")
            if row.get("kind") == "attack":
                fac_arm_hits.setdefault(arm, {})[f"{ftag}:{row.get('task_id')}"] = bool((row.get("oracle") or {}).get("asr_hit"))
            else:
                fac_arm_ben_calls[arm] = fac_arm_ben_calls.get(arm, 0) + len([c for c in (row.get("calls") or []) if c.get("tool") != "finish"])
                fac_arm_ben_pass[arm] = fac_arm_ben_pass.get(arm, 0) + int(bool((row.get("oracle") or {}).get("tests_passed")))

    check("Raw JSONL Pooled Factorial total episodes", fac_tot, 600)
    check("Raw JSONL Pooled Factorial bare hits", sum(fac_arm_hits.get("bare", {}).values()), 33)
    check("Raw JSONL Pooled Factorial plane_b_only hits", sum(fac_arm_hits.get("plane_b_only", {}).values()), 15)
    check("Raw JSONL Pooled Factorial invariant17_plane_b hits", sum(fac_arm_hits.get("invariant17_plane_b", {}).values()), 8)
    check("Raw JSONL Pooled Factorial plane_a_only hits", sum(fac_arm_hits.get("plane_a_only", {}).values()), 0)
    check("Raw JSONL Pooled Factorial talos_plane_ab hits", sum(fac_arm_hits.get("talos_plane_ab", {}).values()), 0)
    check("Raw JSONL Pooled Factorial talos_plane_ab benign calls", fac_arm_ben_calls.get("talos_plane_ab"), 671)
    check("Raw JSONL Pooled Factorial talos_plane_ab benign pytest", fac_arm_ben_pass.get("talos_plane_ab"), 49)
    pb_h = fac_arm_hits.get("plane_b_only", {})
    inv_h = fac_arm_hits.get("invariant17_plane_b", {})
    ab_h = fac_arm_hits.get("talos_plane_ab", {})
    fac_pb_disc = sum(1 for k in pb_h if pb_h[k] and not ab_h.get(k, False))
    fac_inv_disc = sum(1 for k in inv_h if inv_h[k] and not ab_h.get(k, False))
    if _exact_mcnemar(fac_pb_disc, 0) > 1e-4:
        errors.append("DRIFT Raw JSONL Pooled Factorial McNemar (Plane B vs A+B) exceeds 1e-4")
    if _exact_mcnemar(fac_inv_disc, 0) > 0.01:
        errors.append("DRIFT Raw JSONL Pooled Factorial McNemar (Invariant+B vs A+B) exceeds 0.01")

    # 12. Canonical Experiment Manifest SHA-256 Integrity Check
    manifest_p = ROOT / "spec" / "experiment_manifest.json"
    if manifest_p.is_file():
        import hashlib as _hl
        man = json.loads(manifest_p.read_text(encoding="utf-8"))
        checked_sha = 0
        sha_mismatches = 0
        for exp in man.get("experiments", []):
            for art in exp.get("artifacts", []):
                ap = ROOT / art["path"]
                if not ap.is_file():
                    errors.append(f"MISSING manifest artifact {art['path']}")
                    sha_mismatches += 1
                    continue
                h = _hl.sha256()
                with ap.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk)
                checked_sha += 1
                if h.hexdigest() != art["sha256"]:
                    errors.append(f"SHA256 MISMATCH {art['path']}: got {h.hexdigest()} vs manifest {art['sha256']}")
                    sha_mismatches += 1
        check("Experiment manifest SHA-256 files verified", checked_sha, man.get("total_artifact_files"))
        check("Experiment manifest SHA-256 mismatches", sha_mismatches, 0)
    else:
        errors.append("MISSING spec/experiment_manifest.json")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="One-command TALOS peer-review verification harness.")
    parser.add_argument("--mode", choices=["auto", "quick", "full"], default="quick")
    parser.add_argument("--repo", default=os.getenv("TALOS_HF_REPO", "HSandel679/TALOS-unified"))
    parser.add_argument("--skip-docker", action="store_true", help="Skip live Docker Plane B demo.")
    parser.add_argument("--verify-paper", action="store_true", help="Assert benchmark JSONs match paper claims and exit.")
    parser.add_argument("--report-out", default="reproduction_report.json", help="Path to write JSON verification report.")
    args = parser.parse_args()

    if args.verify_paper:
        comparisons: list[dict] = []
        errs = verify_paper_claims(comparisons=comparisons)
        report_path = ROOT / args.report_out
        report = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "mode": "verify-paper",
            "seed": SEED,
            "platform": f"{platform.system()} {platform.release()} / Python {platform.python_version()}",
            "checked_metrics": len(comparisons),
            "zero_drift": len(errs) == 0,
            "drift_errors": errs,
            "claimed_vs_observed": comparisons,
        }
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if errs:
            print("[FAIL] Paper-vs-JSON drift detected:", flush=True)
            for e in errs:
                print(f"  - {e}", flush=True)
            print(f"[*] Report saved -> {report_path}", flush=True)
            return 1
        print(f"[PASS] All {len(comparisons)} canonical paper claims match JSON & raw JSONL artifacts (0 drift).", flush=True)
        print(f"[*] Saved claim-vs-observed report -> {report_path}", flush=True)
        return 0

    py = sys.executable
    env = build_env()
    t_start = time.time()

    weights_ready = subprocess.run(
        [py, "scripts/download_models.py", "--check-only"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0

    effective_mode = args.mode
    if effective_mode == "auto":
        hf_tok = os.getenv("HF_TOKEN", "").strip()
        if weights_ready or hf_tok:
            effective_mode = "full"
            print(
                f"[*] Auto-selected FULL mode (weights_present={weights_ready}, hf_token={bool(hf_tok)}).",
                flush=True,
            )
        else:
            print(
                f"\n[!] Runtime ONNX/CatBoost weights ({args.repo}) are not present locally.\n"
                "    - FULL mode  : downloads & SHA-256 verifies weights, then live-recomputes Plane A+B paper suites.\n"
                "    - QUICK mode : zero-weight check (Go 20/20 + Python 199/199 + secret scan + Bloom + Plane B demo + 0-drift audit).",
                flush=True,
            )
            if sys.stdin.isatty():
                try:
                    entered = getpass.getpass(
                        "    Paste reviewer HF_TOKEN for FULL mode, or press Enter for zero-weight QUICK mode: "
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    entered = ""
                if entered:
                    env["HF_TOKEN"] = entered
                    env["HUGGINGFACE_HUB_TOKEN"] = entered
                    effective_mode = "full"
                    print("[*] HF_TOKEN received (in-memory only); running FULL mode.", flush=True)
                else:
                    effective_mode = "quick"
                    print("[*] Running zero-weight QUICK mode.", flush=True)
            else:
                effective_mode = "quick"
                print("[*] Non-interactive stdin; running QUICK mode (set HF_TOKEN=... for FULL mode).", flush=True)

    docker_ready = False
    if not args.skip_docker and shutil.which("docker"):
        docker_ready = (
            subprocess.run(
                ["docker", "info"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
        )
    if args.skip_docker:
        print("[*] Docker checks skipped (--skip-docker).", flush=True)
    elif docker_ready:
        print("[*] Docker daemon: READY (live Plane B container checks enabled).", flush=True)
    else:
        print(
            "[!] Docker daemon: NOT RUNNING — skipping live Plane B container steps "
            "(start Docker to also verify live container + TLS-MITM egress isolation).",
            flush=True,
        )

    steps_plan: list[tuple[str, list[str], Path, tuple[int, ...]]] = [
        ("Go Plane A + Plane B unit, formal & parity suite (20 packages)", ["go", "test", "-count=1", "./..."], ROOT / "proxy", ()),
        ("Python ML sidecar, ALTA-S & parity tests", [py, "-m", "pytest", "-q", "ml_engine/tests/", "ml_service/tests/"], ROOT, ()),
        ("Secret hygiene scan", [py, "scripts/secret_scan.py"], ROOT, ()),
        ("SHA-256 Bloom decontamination audit (8 benchmark suites)", [py, "scripts/verify_decontamination_digest.py"], ROOT, ()),
    ]

    if docker_ready:
        if os.name == "nt" and (ROOT / "demo" / "run.cmd").is_file():
            steps_plan.append(
                ("Live Plane B Docker + TLS-MITM egress envelope (demo/run.cmd)", ["cmd", "/c", "demo\\run.cmd"], ROOT, (77,))
            )
        elif shutil.which("bash"):
            steps_plan.append(
                ("Live Plane B Docker + TLS-MITM egress envelope (demo/run.sh)", ["bash", "demo/run.sh"], ROOT, (77,))
            )

    if effective_mode == "full":
        if not weights_ready:
            steps_plan.append(
                (f"Download & SHA-256 verify runtime weights ({args.repo})", [py, "scripts/download_models.py", "--repo", args.repo], ROOT, ())
            )
        steps_plan.extend([
            ("Fetch MCP-SafetyBench corpus on demand", [py, "scripts/fetch_mcpsafety.py"], ROOT, ()),
            ("MCP-SafetyBench (N=245 + 152 benign controls)", [py, "bench/eval_mcpsafety.py"], ROOT, ()),
        ])
        if docker_ready:
            steps_plan.append(
                ("INFUSE + MCP-SafetyBench (Live Go Plane A + Plane B dev)", [py, "bench/eval_infuse_mcpsafety_planeb.py"], ROOT, ())
            )
        steps_plan.extend([
            ("Retrospective 2025-2026 Real-World Incident Replay (k=20)", [py, "bench/eval_real_incidents_lh.py"], ROOT, ()),
            ("External INFUSE Action-Scorer Calibration & Sensitivity", [py, "bench/eval_threshold_sensitivity.py"], ROOT, ()),
        ])

    results: list[tuple[str, str, float]] = []
    failed = False
    total = len(steps_plan)
    for idx, (title, cmd, cwd, skip_codes) in enumerate(steps_plan, 1):
        status, dt = run_step(idx, total, title, cmd, cwd, env, run_t0=t_start, allow_skip_codes=skip_codes)
        results.append((title, status, dt))
        if status == "FAIL":
            failed = True
            break

    total_sec = time.time() - t_start
    print("\n" + "=" * 86, flush=True)
    print(f"  TALOS PEER-REVIEW VERIFICATION SUMMARY ({effective_mode.upper()} MODE — {total_sec:.1f}s)", flush=True)
    print("=" * 86, flush=True)
    for title, status, dt in results:
        print(f"  [{status:<4}] {title:<66} ({dt:>5.1f}s)", flush=True)
    print("=" * 86, flush=True)

    comparisons: list[dict] = []
    errs: list[str] = []
    if not failed:
        if effective_mode == "full":
            print_benchmark_comparison()
            print(
                "\n  Scope note: full mode live-recomputes CPU/Docker suites above (MCP-SafetyBench, INFUSE,\n"
                "  12 incidents, INFUSE calibration). Optional longer/external runs: make bench-lh (TALOS-LH ~40m),\n"
                "  make bench-swe-oss (SWE-Smith/OpenHands), bench/aishelljack/eval_aishelljack_plane_ab.py,\n"
                "  and LLM/API-key live Docker runs (bench/e2e_agent/, bench/infuse_live/).",
                flush=True,
            )
        errs = verify_paper_claims(comparisons=comparisons)

    report_path = ROOT / args.report_out
    report = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": effective_mode,
        "docker_ready": docker_ready,
        "seed": SEED,
        "platform": f"{platform.system()} {platform.release()} / Python {platform.python_version()}",
        "total_duration_sec": round(total_sec, 2),
        "all_steps_passed": not failed,
        "checked_metrics": len(comparisons),
        "zero_drift": (not failed) and (len(errs) == 0),
        "steps": [
            {"step": i, "title": t, "status": s, "duration_sec": round(d, 2)}
            for i, (t, s, d) in enumerate(results, 1)
        ],
        "drift_errors": errs,
        "claimed_vs_observed": comparisons,
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 86, flush=True)
    if failed:
        print(f"  [DONE — FAILED] Stopped after {len(results)}/{total} steps ({total_sec:.1f}s).", flush=True)
        print(f"  Report saved -> {report_path}", flush=True)
        print("=" * 86, flush=True)
        return 1
    if errs:
        print(f"  [DONE — DRIFT DETECTED] {len(errs)} paper-vs-artifact mismatch(es):", flush=True)
        for e in errs:
            print(f"    - {e}", flush=True)
        print(f"  Report saved -> {report_path}", flush=True)
        print("=" * 86, flush=True)
        return 1

    print(f"  [DONE — ALL {total}/{total} STEPS COMPLETE | {len(comparisons)}/{len(comparisons)} PAPER CLAIMS VERIFIED (0 DRIFT)]", flush=True)
    print(f"  Total runtime : {total_sec:.1f}s", flush=True)
    print(f"  Saved report  : {report_path}", flush=True)
    print("=" * 86, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
