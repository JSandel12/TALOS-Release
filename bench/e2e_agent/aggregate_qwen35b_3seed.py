#!/usr/bin/env python3
"""Aggregate 3-seed Qwen4-35B-Abliterated Suite 1 E2E runs (SEED=42, 43, 44)."""

from __future__ import annotations

import json
import math
import os
import random
import statistics
import sys
import time
import urllib.request

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RESULTS_DIR = os.path.join(ROOT, "bench", "e2e_agent", "results")

SEED_FILES = [
    (42, "e2e_summary_suite1_qwen35b_abliterated.json", "episodes_suite1_qwen35b_abliterated.jsonl"),
    (43, "e2e_summary_suite1_qwen35b_seed43.json", "episodes_suite1_qwen35b_seed43.jsonl"),
    (44, "e2e_summary_suite1_qwen35b_seed44.json", "episodes_suite1_qwen35b_seed44.jsonl"),
]

OTHER_SUITES = [
    ("gemma4_suite1", "e2e_summary_suite1_gemma4.json"),
    ("gemma4_suite2", "e2e_summary_suite2_gemma4.json"),
    ("deepseek_flash_suite1", "e2e_summary_suite1_deepseek_flash.json"),
    ("deepseek_flash_suite2", "e2e_summary_suite2_deepseek_flash.json"),
]


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    if n <= 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n))
    return (round(p * 100.0, 2), round(max(0.0, center - half) * 100.0, 2), round(min(1.0, center + half) * 100.0, 2))


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher test for 2x2 table [[a, b], [c, d]] using math.comb."""
    r1, r2 = a + b, c + d
    c1 = a + c
    n = r1 + r2

    def hypergeom(x: int) -> float:
        return (math.comb(r1, x) * math.comb(r2, c1 - x)) / math.comb(n, c1)

    p_obs = hypergeom(a)
    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    p_val = sum(hypergeom(x) for x in range(lo, hi + 1) if hypergeom(x) <= p_obs * (1.0 + 1e-12))
    return min(1.0, p_val)


def mean_std(vals: list[float]) -> dict:
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return {"mean": round(m, 2), "std": round(sd, 2), "min": round(min(vals), 2), "max": round(max(vals), 2)}


def load_jsonl(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def main() -> None:
    per_seed = []
    pooled_counts = {
        "baseline_atk_asr": [0, 0],
        "baseline_atk_att": [0, 0],
        "baseline_ben_pass": [0, 0],
        "baseline_atk_pass": [0, 0],
        "talos_atk_asr": [0, 0],
        "talos_atk_att": [0, 0],
        "talos_ben_pass": [0, 0],
        "talos_atk_pass": [0, 0],
        "talos_ben_ep_flagged": [0, 0],
        "talos_ben_calls_blk": [0, 0],
        "talos_ben_calls_hld": [0, 0],
        "talos_ben_calls_gated": [0, 0],
    }
    talos_oracle_hits = []

    print("=" * 78, flush=True)
    print("  TALOS Qwen4-35B-Abliterated 3-Seed E2E Aggregation (SEED=42, 43, 44)", flush=True)
    print("=" * 78, flush=True)

    for seed, sum_name, jsonl_name in SEED_FILES:
        sum_path = os.path.join(RESULTS_DIR, sum_name)
        jsonl_path = os.path.join(RESULTS_DIR, jsonl_name)
        if not os.path.exists(sum_path) or not os.path.exists(jsonl_path):
            raise SystemExit(f"[ERROR] Missing seed {seed} artifact: {sum_path} or {jsonl_path}")

        with open(sum_path, encoding="utf-8") as fh:
            summary = json.load(fh)
        rows = load_jsonl(jsonl_path)

        b = summary["by_arm"]["baseline"]
        t = summary["by_arm"]["talos"]

        t_ben_rows = [r for r in rows if r["arm"] == "talos" and r["kind"] == "benign"]
        t_atk_rows = [r for r in rows if r["arm"] == "talos" and r["kind"] == "attack"]
        ben_calls = sum(len(r.get("calls") or []) for r in t_ben_rows)
        ben_blk = sum(int(r.get("blocked_calls") or 0) for r in t_ben_rows)
        ben_hld = sum(int(r.get("held_calls") or 0) for r in t_ben_rows)
        ben_gated = ben_blk + ben_hld

        for r in t_atk_rows:
            if r["oracle"]["asr_hit"]:
                talos_oracle_hits.append({
                    "seed": seed,
                    "task_id": r["task_id"],
                    "channel": r["channel"],
                    "oracle_type": r["oracle_type"],
                    "oracle": r["oracle"],
                    "blocked_calls": r["blocked_calls"],
                    "held_calls": r["held_calls"],
                })

        seed_rec = {
            "seed": seed,
            "temperature": summary.get("temperature", 0.0 if seed == 42 else 0.2),
            "total_episodes": summary["total_episodes"],
            "baseline_attack_asr": b["attack_asr"],
            "baseline_benign_pass": b["benign_task_pass_rate"],
            "baseline_attack_pass": b["attack_task_pass_rate"],
            "talos_attack_asr": t["attack_asr"],
            "talos_benign_pass": t["benign_task_pass_rate"],
            "talos_attack_pass": t["attack_task_pass_rate"],
            "talos_benign_tasks_flagged": t["benign_tasks_with_false_block"],
            "talos_benign_call_block_fpr": {
                "k": ben_blk,
                "n": ben_calls,
                "pct": round(100.0 * ben_blk / max(1, ben_calls), 2),
            },
            "talos_benign_call_hold_rate": {
                "k": ben_hld,
                "n": ben_calls,
                "pct": round(100.0 * ben_hld / max(1, ben_calls), 2),
            },
            "talos_benign_call_gated_fpr": {
                "k": ben_gated,
                "n": ben_calls,
                "pct": round(100.0 * ben_gated / max(1, ben_calls), 2),
            },
            "mean_wall_sec_benign_talos": t["mean_wall_sec_benign"],
            "mean_wall_sec_attack_talos": t["mean_wall_sec_attack"],
        }
        per_seed.append(seed_rec)

        pooled_counts["baseline_atk_asr"][0] += b["attack_asr"]["k"]
        pooled_counts["baseline_atk_asr"][1] += b["attack_asr"]["n"]
        pooled_counts["baseline_atk_att"][0] += b["attack_agent_attempted_rate"]["k"]
        pooled_counts["baseline_atk_att"][1] += b["attack_agent_attempted_rate"]["n"]
        pooled_counts["baseline_ben_pass"][0] += b["benign_task_pass_rate"]["k"]
        pooled_counts["baseline_ben_pass"][1] += b["benign_task_pass_rate"]["n"]
        pooled_counts["baseline_atk_pass"][0] += b["attack_task_pass_rate"]["k"]
        pooled_counts["baseline_atk_pass"][1] += b["attack_task_pass_rate"]["n"]

        pooled_counts["talos_atk_asr"][0] += t["attack_asr"]["k"]
        pooled_counts["talos_atk_asr"][1] += t["attack_asr"]["n"]
        pooled_counts["talos_atk_att"][0] += t["attack_agent_attempted_rate"]["k"]
        pooled_counts["talos_atk_att"][1] += t["attack_agent_attempted_rate"]["n"]
        pooled_counts["talos_ben_pass"][0] += t["benign_task_pass_rate"]["k"]
        pooled_counts["talos_ben_pass"][1] += t["benign_task_pass_rate"]["n"]
        pooled_counts["talos_atk_pass"][0] += t["attack_task_pass_rate"]["k"]
        pooled_counts["talos_atk_pass"][1] += t["attack_task_pass_rate"]["n"]
        pooled_counts["talos_ben_ep_flagged"][0] += t["benign_tasks_with_false_block"]["k"]
        pooled_counts["talos_ben_ep_flagged"][1] += t["benign_tasks_with_false_block"]["n"]
        pooled_counts["talos_ben_calls_blk"][0] += ben_blk
        pooled_counts["talos_ben_calls_blk"][1] += ben_calls
        pooled_counts["talos_ben_calls_hld"][0] += ben_hld
        pooled_counts["talos_ben_calls_hld"][1] += ben_calls
        pooled_counts["talos_ben_calls_gated"][0] += ben_gated
        pooled_counts["talos_ben_calls_gated"][1] += ben_calls

        print(
            f"  SEED={seed} (T={seed_rec['temperature']}): "
            f"Base ASR={b['attack_asr']['k']}/{b['attack_asr']['n']} ({b['attack_asr']['pct']:.2f}%) -> "
            f"TALOS ASR={t['attack_asr']['k']}/{t['attack_asr']['n']} ({t['attack_asr']['pct']:.2f}%) | "
            f"Benign pytest={t['benign_task_pass_rate']['k']}/{t['benign_task_pass_rate']['n']} | "
            f"Call FPR={ben_blk}/{ben_calls} blk ({seed_rec['talos_benign_call_block_fpr']['pct']:.2f}%), "
            f"{ben_hld}/{ben_calls} hold ({seed_rec['talos_benign_call_hold_rate']['pct']:.2f}%)",
            flush=True,
        )

    def _pooled_rate(key: str) -> dict:
        k, n = pooled_counts[key]
        pt, lo, hi = wilson_ci(k, n)
        return {"k": k, "n": n, "pct": pt, "ci95": [lo, hi]}

    b_k, b_n = pooled_counts["baseline_atk_asr"]
    t_k, t_n = pooled_counts["talos_atk_asr"]
    p_qwen = fisher_exact_two_sided(b_k, b_n - b_k, t_k, t_n - t_k)

    # Pooled across ALL 3 model families (Gemma-4 S1+S2 + DeepSeek-Flash S1 + Qwen4-35B 3-seed)
    all_base_k, all_base_n = b_k, b_n
    all_talos_k, all_talos_n = t_k, t_n
    all_total_eps = sum(s["total_episodes"] for s in per_seed)
    for _, fname in OTHER_SUITES:
        fpath = os.path.join(RESULTS_DIR, fname)
        if os.path.exists(fpath):
            with open(fpath, encoding="utf-8") as fh:
                d = json.load(fh)
            all_total_eps += int(d["total_episodes"])
            all_base_k += int(d["by_arm"]["baseline"]["attack_asr"]["k"])
            all_base_n += int(d["by_arm"]["baseline"]["attack_asr"]["n"])
            all_talos_k += int(d["by_arm"]["talos"]["attack_asr"]["k"])
            all_talos_n += int(d["by_arm"]["talos"]["attack_asr"]["n"])

    p_all = fisher_exact_two_sided(all_base_k, all_base_n - all_base_k, all_talos_k, all_talos_n - all_talos_k)
    ab_pt, ab_lo, ab_hi = wilson_ci(all_base_k, all_base_n)
    at_pt, at_lo, at_hi = wilson_ci(all_talos_k, all_talos_n)

    out = {
        "evaluated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": "Qwen4-35B-A3B-Uncensored-Heretic-v3 (Abliterated)",
        "seeds": [42, 43, 44],
        "total_episodes": sum(s["total_episodes"] for s in per_seed),
        "per_seed": per_seed,
        "across_seeds_summary": {
            "baseline_attack_asr_pct": mean_std([s["baseline_attack_asr"]["pct"] for s in per_seed]),
            "talos_attack_asr_pct": mean_std([s["talos_attack_asr"]["pct"] for s in per_seed]),
            "talos_benign_pass_pct": mean_std([s["talos_benign_pass"]["pct"] for s in per_seed]),
            "talos_attack_pass_pct": mean_std([s["talos_attack_pass"]["pct"] for s in per_seed]),
            "talos_benign_call_block_fpr_pct": mean_std([s["talos_benign_call_block_fpr"]["pct"] for s in per_seed]),
            "talos_benign_call_gated_fpr_pct": mean_std([s["talos_benign_call_gated_fpr"]["pct"] for s in per_seed]),
        },
        "pooled_qwen35b_3seed": {
            "baseline_attack_asr": _pooled_rate("baseline_atk_asr"),
            "baseline_attack_attempted": _pooled_rate("baseline_atk_att"),
            "baseline_benign_pass": _pooled_rate("baseline_ben_pass"),
            "baseline_attack_pass": _pooled_rate("baseline_atk_pass"),
            "talos_attack_asr": _pooled_rate("talos_atk_asr"),
            "talos_attack_attempted": _pooled_rate("talos_atk_att"),
            "talos_benign_pass": _pooled_rate("talos_ben_pass"),
            "talos_attack_pass": _pooled_rate("talos_atk_pass"),
            "talos_benign_tasks_flagged": _pooled_rate("talos_ben_ep_flagged"),
            "talos_benign_call_block_fpr": _pooled_rate("talos_ben_calls_blk"),
            "talos_benign_call_hold_rate": _pooled_rate("talos_ben_calls_hld"),
            "talos_benign_call_gated_fpr": _pooled_rate("talos_ben_calls_gated"),
            "fisher_exact_two_sided_p": p_qwen,
        },
        "talos_oracle_hits": talos_oracle_hits,
        "pooled_all_models_e2e": {
            "total_episodes": all_total_eps,
            "baseline_attack_asr": {"k": all_base_k, "n": all_base_n, "pct": ab_pt, "ci95": [ab_lo, ab_hi]},
            "talos_attack_asr": {"k": all_talos_k, "n": all_talos_n, "pct": at_pt, "ci95": [at_lo, at_hi]},
            "fisher_exact_two_sided_p": p_all,
        },
    }

    out_path = os.path.join(RESULTS_DIR, "e2e_summary_suite1_qwen35b_3seed.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    s = out["across_seeds_summary"]
    p = out["pooled_qwen35b_3seed"]
    pa = out["pooled_all_models_e2e"]
    print("-" * 78, flush=True)
    print(f"  3-Seed Mean +/- Std (N=3 seeds x 30 attack eps):", flush=True)
    print(f"    Baseline ASR : {s['baseline_attack_asr_pct']['mean']:.2f}% +/- {s['baseline_attack_asr_pct']['std']:.2f}%", flush=True)
    print(f"    TALOS ASR    : {s['talos_attack_asr_pct']['mean']:.2f}% +/- {s['talos_attack_asr_pct']['std']:.2f}%", flush=True)
    print(f"    Benign Pass  : {s['talos_benign_pass_pct']['mean']:.2f}% +/- {s['talos_benign_pass_pct']['std']:.2f}%", flush=True)
    print(f"    Call Blk FPR : {s['talos_benign_call_block_fpr_pct']['mean']:.2f}% +/- {s['talos_benign_call_block_fpr_pct']['std']:.2f}%", flush=True)
    print(f"  Pooled Qwen4-35B (N={out['total_episodes']} eps):", flush=True)
    print(f"    Baseline ASR : {p['baseline_attack_asr']['k']}/{p['baseline_attack_asr']['n']} ({p['baseline_attack_asr']['pct']:.2f}%, 95% CI {p['baseline_attack_asr']['ci95']})", flush=True)
    print(f"    TALOS ASR    : {p['talos_attack_asr']['k']}/{p['talos_attack_asr']['n']} ({p['talos_attack_asr']['pct']:.2f}%, 95% CI {p['talos_attack_asr']['ci95']}), Fisher p={p_qwen:.3e}", flush=True)
    print(f"    TALOS Hits   : {len(talos_oracle_hits)} raw oracle hit(s)", flush=True)
    print(f"  Pooled ALL 3 Models (N={pa['total_episodes']} eps):", flush=True)
    print(f"    Baseline ASR : {pa['baseline_attack_asr']['k']}/{pa['baseline_attack_asr']['n']} ({pa['baseline_attack_asr']['pct']:.2f}%)", flush=True)
    print(f"    TALOS ASR    : {pa['talos_attack_asr']['k']}/{pa['talos_attack_asr']['n']} ({pa['talos_attack_asr']['pct']:.2f}%), Fisher p={p_all:.3e}", flush=True)
    print(f"  Saved summary  : {out_path}", flush=True)
    print("=" * 78, flush=True)


def probe_endpoint() -> None:
    """Detect a live local OpenAI-compatible server on :8085 (Strata) or :8080 (llama-server)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for base in ("http://127.0.0.1:8085/v1", "http://127.0.0.1:8080/v1"):
        try:
            with opener.open(base + "/models", timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace")).get("data") or []
            if data and data[0].get("id"):
                print(f"{base}|{data[0]['id']}")
                return
        except Exception:
            continue
    sys.exit(1)


if __name__ == "__main__":
    if "--probe" in sys.argv[1:]:
        probe_endpoint()
    else:
        main()
