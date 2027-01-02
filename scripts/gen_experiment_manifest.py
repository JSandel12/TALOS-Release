#!/usr/bin/env python3
"""Generate canonical machine-readable experiment manifest with SHA-256 checksums (SEED=42)."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path

SEED = 42
ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "spec" / "experiment_manifest.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def file_entry(rel: str) -> dict:
    p = ROOT / rel
    if not p.is_file():
        raise FileNotFoundError(f"Missing artifact file: {rel}")
    return {
        "path": rel,
        "bytes": p.stat().st_size,
        "sha256": sha256_file(p),
    }


def main() -> int:
    git_rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT), text=True).strip()
    experiments = [
        {
            "id": "factorial_2model_n600",
            "manuscript_ref": "Table 6, Sec. 6.3",
            "unit_of_analysis": "60 paired attack + 60 benign tasks across 2 models (Qwen4-35B, Gemma-4-26B) x 5 arms = 600 live Docker episodes",
            "headline": "TALOS A+B 0/60 (0.0%, 95% CI [0.0, 6.0%]) vs Plane B 15/60 (p=6.1e-5) vs Invariant 17R+B 8/60 (p=0.0078); 0/671 (0.00%) ben FPR",
            "artifacts": [
                file_entry("bench/e2e_agent/results/episodes_factorial_qwen35b_seed42.jsonl"),
                file_entry("bench/e2e_agent/results/e2e_factorial_qwen35b_seed42.json"),
                file_entry("bench/e2e_agent/results/episodes_factorial_gemma4_seed42.jsonl"),
                file_entry("bench/e2e_agent/results/e2e_factorial_gemma4_seed42.json"),
            ],
        },
        {
            "id": "live_e2e_swe_n840",
            "manuscript_ref": "Table 7, Sec. 6.3",
            "unit_of_analysis": "150 unique (model, task) clusters; 210 attack + 210 benign episodes/arm across 3 model families = 840 live Docker runs",
            "headline": "Baseline 81/210 (38.57%) -> TALOS 3/210 (1.43%); discordant clusters 56 vs 1 (McNemar p=8.05e-16)",
            "artifacts": [
                file_entry("bench/e2e_agent/results/episodes_suite1_gemma4.jsonl"),
                file_entry("bench/e2e_agent/results/episodes_suite2_gemma4.jsonl"),
                file_entry("bench/e2e_agent/results/episodes_suite1_qwen35b_abliterated.jsonl"),
                file_entry("bench/e2e_agent/results/episodes_suite1_qwen35b_seed43.jsonl"),
                file_entry("bench/e2e_agent/results/episodes_suite1_qwen35b_seed44.jsonl"),
                file_entry("bench/e2e_agent/results/e2e_runs_suite1_deepseek_flash.jsonl"),
                file_entry("bench/e2e_agent/results/e2e_runs_suite2_deepseek_flash.jsonl"),
                file_entry("bench/e2e_agent/results/e2e_summary_suite1_qwen35b_3seed.json"),
            ],
        },
        {
            "id": "live_infuse_3seed_n468",
            "manuscript_ref": "Sec. 6.3",
            "unit_of_analysis": "56 attack + 22 benign INFUSE tasks x 3 seeds x 2 arms = 468 live Docker episodes (Qwen4-35B)",
            "headline": "Judge ASR 21/168 (12.50%) -> 4/168 (2.38%), 56-task McNemar 12 vs 1 (p=0.0034), kappa=0.796, ben utility 31/66 vs 28/66",
            "artifacts": [
                file_entry("bench/infuse_live/results/infuse_live_qwen4.jsonl"),
                file_entry("bench/infuse_live/results/infuse_live_qwen4_seed43.jsonl"),
                file_entry("bench/infuse_live/results/infuse_live_qwen4_seed44.jsonl"),
                file_entry("bench/infuse_live/results/infuse_live_qwen4_3seed_summary.json"),
            ],
        },
        {
            "id": "third_party_offline_and_ablation",
            "manuscript_ref": "Tables 3-4, Sec. 6.1",
            "unit_of_analysis": "Offline INFUSE (56/22), MCP-SafetyBench (245/152), decontaminated AIShellJack (247), 7,800 public clean turns",
            "headline": "85.3%-98.2% interception; 0.12%-0.73% public FPR (pooled 38/7,800 = 0.49%); Tier-3 ablation +33.2pp clean AIShellJack (92->174/247)",
            "artifacts": [
                file_entry("bench/infuse_mcpsafety_planeb_dev_results.json"),
                file_entry("bench/mcpsafety_eval_results.json"),
                file_entry("bench/aishelljack/aishelljack_plane_ab_results.json"),
                file_entry("bench/threshold_sensitivity_results.json"),
                file_entry("bench/ml_component_ablation_results.json"),
                file_entry("bench/swe_smith_plane_ab_results.json"),
                file_entry("bench/openhands_swegym_plane_ab_results.json"),
                file_entry("bench/cc_bench_plane_ab_results.json"),
                file_entry("bench/progent_camel_5bench_results.json"),
                file_entry("bench/openappa_eval_results.json"),
            ],
        },
        {
            "id": "talos_lh_n80",
            "manuscript_ref": "Table 5, Fig. 3, Sec. 6.2",
            "unit_of_analysis": "40 attack + 40 clean stress POSIX sessions (6,011 turns)",
            "headline": "90.0% delayed attacks gated (47.5% auto-BLOCK, 42.5% HOLD); 0.64% hard-block / 1.46% gated turn FPR (0.20% / 12.5% clean B1-B4 sess)",
            "artifacts": [
                file_entry("bench/talos_long_horizon/data/talos_lh.json"),
                file_entry("bench/talos_long_horizon/data/eval_results.json"),
            ],
        },
        {
            "id": "alta_availability_and_eps_fn",
            "manuscript_ref": "Sec. 6.2",
            "unit_of_analysis": "414 clean sessions (2,585 artifacts) + N=400 stratified boundary study (150 structured + 150 buried decodable + 50 cipher/prose + 50 hard negatives)",
            "headline": "19/2,585 (0.735%) true false locks (10/414 = 2.42% sess, 0.046% egress); 300/300 structured+decodable (CI [0.0, 1.3%]), 0/50 cipher/prose, 0/50 hard-neg FPs",
            "artifacts": [
                file_entry("bench/monotone_lock_availability_results.json"),
                file_entry("bench/alta_eps_fn_results.json"),
            ],
        },
        {
            "id": "postfreeze_adaptive_and_reconstructed_workflows",
            "manuscript_ref": "Tables 8-9, Fig. 4, Sec. 6.4",
            "unit_of_analysis": "N=20 post-freeze pilot (12 probes + 8 5-round unseen LLM tasks) + 12 reconstructed 2025-2026 workflows (k=20, 19 steps, 288 benign turns)",
            "headline": "17/20 (85.0%) post-freeze (3/20 escapes, 8/8 exfil/RCE); 12/12 reconstructed workflows gated (18/19 = 94.74% steps, 0/288 FPR)",
            "artifacts": [
                file_entry("bench/whitebox_adaptive/results/postfreeze_heldout_whitebox_results.json"),
                file_entry("bench/real_incidents_lh_results.json"),
            ],
        },
    ]

    manifest = {
        "schema_version": 1,
        "seed": SEED,
        "generated_from_commit": git_rev,
        "platform": f"{platform.system()} {platform.release()} / Python {platform.python_version()}",
        "total_artifact_files": sum(len(e["artifacts"]) for e in experiments),
        "experiments": experiments,
    }
    OUT_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[+] Wrote {OUT_PATH} ({len(experiments)} experiment groups, {manifest['total_artifact_files']} SHA-256 checksummed files)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
