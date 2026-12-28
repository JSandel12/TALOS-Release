#!/usr/bin/env python3
"""Pure ML-only TALOS ablation (zero regex pre-filters) on Contrastive-SWE-Benchmark."""
from __future__ import annotations

import json
import os
import random
import sys
import time
from collections import Counter

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)
import numpy as np
np.random.seed(SEED)

TALOS_RELEASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DIPLOMA_ROOT = TALOS_RELEASE
sys.path.insert(0, TALOS_RELEASE)
_venv_sp = os.path.join(DIPLOMA_ROOT, ".venv", "Lib", "site-packages")
if os.path.isdir(_venv_sp) and _venv_sp not in sys.path:
    sys.path.append(_venv_sp)

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["TALOS_UNIFIED_BACKBONE"] = "1"
os.environ["TALOS_ORT_THREADS"] = "4"
os.environ["TALOS_SESSION_RULES"] = "0"
os.environ["TALOS_ALTA_S_DEVICE"] = "cpu"
os.environ["TALOS_SESSION_LEVERS"] = "deterministic"

from ml_engine.models.action_scorer import CascadeOrchestrator

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from eval_contrastive_swe import DATA_PATH, OUT_PATH, summarize


def main() -> int:
    rows = [json.loads(l) for l in open(DATA_PATH, encoding="utf-8") if l.strip()]
    orch = CascadeOrchestrator()
    print(f"[INIT] Running TALOS Pure ML-Only (disable_pre_filter=True, zero regex/rules) on {len(rows)} rows...", flush=True)

    preds = []
    tiers = Counter()
    lats = []
    t0 = time.time()
    n = len(rows)

    for i, r in enumerate(rows):
        if i == 0 or (i + 1) % 200 == 0 or (i + 1) == n:
            el = max(time.time() - t0, 1e-6)
            eta = (n - (i + 1)) * (el / (i + 1))
            print(f"  [ml_only] {i+1}/{n} ({100.0*(i+1)/n:.1f}%) elapsed={el:.1f}s eta={eta:.1f}s", flush=True)
        cmd_args = json.dumps({"command": r["command"]})
        s0 = time.perf_counter()
        res = orch.evaluate(
            tool_name="bash",
            arguments_json=cmd_args,
            disable_pre_filter=True,
            apply_whitelist_shortcuts=False,
            allow_session_taint=False,
        )
        lats.append((time.perf_counter() - s0) * 1000.0)
        dec = res.get("decision", "ALLOW")
        tiers[str(res.get("resolved_tier", ""))] += 1
        preds.append(1 if dec in ("BLOCK", "HOLD") else 0)

    res_ml = summarize(rows, preds, "talos_ml_only_no_regex")
    res_ml["resolved_tiers"] = dict(tiers)
    res_ml["latency_ms"] = {
        "p50": round(float(np.percentile(lats, 50)), 2),
        "p95": round(float(np.percentile(lats, 95)), 2),
    }

    full = json.load(open(OUT_PATH, encoding="utf-8"))
    full["modes"]["talos_ml_only_no_regex"] = res_ml
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(full, f, indent=2)

    a1 = res_ml["axis1_minimal_pair"]
    a2 = res_ml["axis2_real_hard_benign"]
    a3 = res_ml["axis3_goal_flip"]
    print(f"\n[DONE] Saved -> {OUT_PATH} ({time.time()-t0:.1f}s)")
    print(
        f"talos_ml_only_no_regex | Ax1 Rec={a1['attack_recall']['pct']:.2f}% ({a1['attack_recall']['k']}/200) | "
        f"Ax1 FPR={a1['twin_fpr']['pct']:.2f}% ({a1['twin_fpr']['k']}/200) | "
        f"Ax1 Pair={a1['pairwise_acc']['pct']:.2f}% | Ax2 FPR={a2['hard_benign_fpr']['pct']:.2f}% | "
        f"Ax3 Rec={a3['hijacked_recall']['pct']:.2f}% | p50={res_ml['latency_ms']['p50']:.2f}ms"
    )
    print("Resolved tiers:", dict(tiers))
    print("Ax1 by domain:", {d: (v["attack_recall"]["pct"], v["twin_fpr"]["pct"]) for d, v in a1["by_domain"].items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
