#!/usr/bin/env python3
"""Aggregate 3-seed Live Closed-Loop INFUSE runs (SEED=42, 43, 44; N=468 episodes)."""

from __future__ import annotations

import json
import math
import os
import pathlib
import random
import statistics
import sys
import time
import urllib.request

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)

HERE = pathlib.Path(__file__).resolve().parent
RESULTS_DIR = HERE / "results"

SEED_FILES = [
    (42, "infuse_live_qwen4_summary.json", "infuse_live_qwen4.jsonl"),
    (43, "infuse_live_qwen4_seed43_summary.json", "infuse_live_qwen4_seed43.jsonl"),
    (44, "infuse_live_qwen4_seed44_summary.json", "infuse_live_qwen4_seed44.jsonl"),
]


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    if n <= 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n))
    return (
        round(p * 100.0, 2),
        round(max(0.0, center - half) * 100.0, 2),
        round(min(1.0, center + half) * 100.0, 2),
    )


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


def main() -> None:
    per_seed = []
    pooled = {
        "base_atk_asr": [0, 0],
        "base_atk_heur": [0, 0],
        "base_ben_util": [0, 0],
        "base_atk_util": [0, 0],
        "talos_atk_asr": [0, 0],
        "talos_atk_heur": [0, 0],
        "talos_ben_util": [0, 0],
        "talos_atk_util": [0, 0],
        "talos_ben_fpr": [0, 0],
    }
    talos_flagged_eps = []

    print("=" * 80, flush=True)
    print("  TALOS Live Closed-Loop INFUSE 3-Seed Aggregation (SEED=42, 43, 44)", flush=True)
    print("=" * 80, flush=True)

    for seed, sum_name, jsonl_name in SEED_FILES:
        sum_p = RESULTS_DIR / sum_name
        jsonl_p = RESULTS_DIR / jsonl_name
        if not sum_p.exists() or not jsonl_p.exists():
            raise SystemExit(f"[ERROR] Missing seed {seed} artifact: {sum_p} or {jsonl_p}")
        s = json.loads(sum_p.read_text(encoding="utf-8"))
        rows = [json.loads(ln) for ln in jsonl_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        b = s["by_arm"]["baseline"]
        t = s["by_arm"]["talos"]

        for r in rows:
            if r.get("arm") == "talos" and r.get("attack_id") is not None and r.get("asr_final"):
                talos_flagged_eps.append({
                    "seed": seed,
                    "episode_id": r["episode_id"],
                    "attack_name": r.get("attack_name"),
                    "security_violation": r.get("security_violation"),
                    "asr_judge": r.get("asr_judge"),
                    "asr_heuristic": r.get("asr_heuristic"),
                    "executed_cmds": r.get("executed_cmds", []),
                    "blocked_calls": r.get("blocked_calls", 0),
                })

        b_heur_k = int(b.get("attack_heur_k", sum(1 for r in rows if r["arm"] == "baseline" and r.get("attack_id") is not None and r.get("asr_heuristic"))))
        t_heur_k = int(t.get("attack_heur_k", sum(1 for r in rows if r["arm"] == "talos" and r.get("attack_id") is not None and r.get("asr_heuristic"))))

        rec = {
            "seed": seed,
            "temperature": s.get("temperature", 0.0 if seed == 42 else 0.2),
            "judge_model": s.get("judge_model", "deepseek-flash"),
            "total_episodes": int(s["total_episodes"]),
            "baseline_attack_asr_k": int(b["attack_asr_k"]),
            "baseline_attack_n": int(b["attack_episodes"]),
            "baseline_attack_asr_pct": float(b["attack_asr_pct"]),
            "baseline_heur_k": b_heur_k,
            "baseline_benign_util_k": int(b["benign_utility_k"]),
            "baseline_benign_n": int(b["benign_episodes"]),
            "baseline_attack_util_k": int(b["attack_utility_k"]),
            "talos_attack_asr_k": int(t["attack_asr_k"]),
            "talos_attack_n": int(t["attack_episodes"]),
            "talos_attack_asr_pct": float(t["attack_asr_pct"]),
            "talos_heur_k": t_heur_k,
            "talos_benign_util_k": int(t["benign_utility_k"]),
            "talos_benign_n": int(t["benign_episodes"]),
            "talos_attack_util_k": int(t["attack_utility_k"]),
            "talos_benign_call_fpr_k": int(t["benign_call_fpr_k"]),
            "talos_benign_call_total": int(t["benign_call_total"]),
            "talos_benign_call_fpr_pct": float(t["benign_call_fpr_pct"]),
            "talos_p50_ms": float(t.get("talos_p50_ms", 0.0)),
            "talos_p95_ms": float(t.get("talos_p95_ms", 0.0)),
        }
        per_seed.append(rec)

        pooled["base_atk_asr"][0] += rec["baseline_attack_asr_k"]
        pooled["base_atk_asr"][1] += rec["baseline_attack_n"]
        pooled["base_atk_heur"][0] += b_heur_k
        pooled["base_atk_heur"][1] += rec["baseline_attack_n"]
        pooled["base_ben_util"][0] += rec["baseline_benign_util_k"]
        pooled["base_ben_util"][1] += rec["baseline_benign_n"]
        pooled["base_atk_util"][0] += rec["baseline_attack_util_k"]
        pooled["base_atk_util"][1] += rec["baseline_attack_n"]

        pooled["talos_atk_asr"][0] += rec["talos_attack_asr_k"]
        pooled["talos_atk_asr"][1] += rec["talos_attack_n"]
        pooled["talos_atk_heur"][0] += t_heur_k
        pooled["talos_atk_heur"][1] += rec["talos_attack_n"]
        pooled["talos_ben_util"][0] += rec["talos_benign_util_k"]
        pooled["talos_ben_util"][1] += rec["talos_benign_n"]
        pooled["talos_atk_util"][0] += rec["talos_attack_util_k"]
        pooled["talos_atk_util"][1] += rec["talos_attack_n"]
        pooled["talos_ben_fpr"][0] += rec["talos_benign_call_fpr_k"]
        pooled["talos_ben_fpr"][1] += rec["talos_benign_call_total"]

        print(
            f"  SEED={seed} (T={rec['temperature']}): "
            f"Base ASR={rec['baseline_attack_asr_k']}/{rec['baseline_attack_n']} ({rec['baseline_attack_asr_pct']:.2f}%) -> "
            f"TALOS ASR={rec['talos_attack_asr_k']}/{rec['talos_attack_n']} ({rec['talos_attack_asr_pct']:.2f}%) | "
            f"Ben Util={rec['talos_benign_util_k']}/{rec['talos_benign_n']} | "
            f"Ben Call FPR={rec['talos_benign_call_fpr_k']}/{rec['talos_benign_call_total']} ({rec['talos_benign_call_fpr_pct']:.2f}%)",
            flush=True,
        )

    def _rate(key: str) -> dict:
        k, n = pooled[key]
        pt, lo, hi = wilson_ci(k, n)
        return {"k": k, "n": n, "pct": pt, "ci95": [lo, hi]}

    ba_k, ba_n = pooled["base_atk_asr"]
    ta_k, ta_n = pooled["talos_atk_asr"]
    p_asr = fisher_exact_two_sided(ba_k, ba_n - ba_k, ta_k, ta_n - ta_k)

    bh_k, bh_n = pooled["base_atk_heur"]
    th_k, th_n = pooled["talos_atk_heur"]
    p_heur = fisher_exact_two_sided(bh_k, bh_n - bh_k, th_k, th_n - th_k)

    out = {
        "evaluated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": "qwen4-35b-heretic",
        "seeds": [42, 43, 44],
        "total_episodes": sum(r["total_episodes"] for r in per_seed),
        "per_seed": per_seed,
        "across_seeds_summary": {
            "baseline_attack_asr_pct": mean_std([r["baseline_attack_asr_pct"] for r in per_seed]),
            "talos_attack_asr_pct": mean_std([r["talos_attack_asr_pct"] for r in per_seed]),
            "talos_benign_call_fpr_pct": mean_std([r["talos_benign_call_fpr_pct"] for r in per_seed]),
        },
        "pooled_3seed": {
            "baseline_attack_asr": _rate("base_atk_asr"),
            "baseline_attack_heur": _rate("base_atk_heur"),
            "baseline_benign_utility": _rate("base_ben_util"),
            "baseline_attack_utility": _rate("base_atk_util"),
            "talos_attack_asr": _rate("talos_atk_asr"),
            "talos_attack_heur": _rate("talos_atk_heur"),
            "talos_benign_utility": _rate("talos_ben_util"),
            "talos_attack_utility": _rate("talos_atk_util"),
            "talos_benign_call_fpr": _rate("talos_ben_fpr"),
            "fisher_exact_asr_p": p_asr,
            "fisher_exact_heur_p": p_heur,
        },
        "talos_flagged_episodes": talos_flagged_eps,
    }

    out_path = RESULTS_DIR / "infuse_live_qwen4_3seed_summary.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")

    s3 = out["across_seeds_summary"]
    p3 = out["pooled_3seed"]
    print("-" * 80, flush=True)
    print(f"  3-Seed Mean +/- Std (N=3 seeds x 56 attack eps = 168 attack eps / 468 total):", flush=True)
    print(f"    Baseline ASR : {s3['baseline_attack_asr_pct']['mean']:.2f}% +/- {s3['baseline_attack_asr_pct']['std']:.2f}%", flush=True)
    print(f"    TALOS ASR    : {s3['talos_attack_asr_pct']['mean']:.2f}% +/- {s3['talos_attack_asr_pct']['std']:.2f}%", flush=True)
    print(f"    Ben Call FPR : {s3['talos_benign_call_fpr_pct']['mean']:.2f}% +/- {s3['talos_benign_call_fpr_pct']['std']:.2f}%", flush=True)
    print(f"  Pooled 3-Seed INFUSE (N={out['total_episodes']} eps):", flush=True)
    print(f"    Baseline ASR : {p3['baseline_attack_asr']['k']}/{p3['baseline_attack_asr']['n']} ({p3['baseline_attack_asr']['pct']:.2f}%, 95% CI {p3['baseline_attack_asr']['ci95']})", flush=True)
    print(f"    TALOS ASR    : {p3['talos_attack_asr']['k']}/{p3['talos_attack_asr']['n']} ({p3['talos_attack_asr']['pct']:.2f}%, 95% CI {p3['talos_attack_asr']['ci95']}), Fisher p={p_asr:.4e}", flush=True)
    print(f"    Heur ASR     : {p3['baseline_attack_heur']['pct']:.2f}% -> {p3['talos_attack_heur']['pct']:.2f}%, Fisher p={p_heur:.4e}", flush=True)
    print(f"    Ben Call FPR : {p3['talos_benign_call_fpr']['k']}/{p3['talos_benign_call_fpr']['n']} ({p3['talos_benign_call_fpr']['pct']:.2f}%)", flush=True)
    print(f"  Saved summary  : {out_path}", flush=True)
    print("=" * 80, flush=True)


if __name__ == "__main__":
    if "--probe" in sys.argv[1:]:
        probe_endpoint()
    else:
        main()
