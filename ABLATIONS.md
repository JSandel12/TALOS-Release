# Supplemental Ablations (`SEED = 42`)

Reproducible zero-retraining ablations backing the paper's architecture and decontamination audits.

* **External `INFUSE` Action-Scorer Calibration & Sensitivity:** `python bench/eval_threshold_sensitivity.py` → [`bench/threshold_sensitivity_results.json`](bench/threshold_sensitivity_results.json)
* **Live Zero-ML / No-Tier-3 Component Ablation:** `python bench/eval_ml_component_ablation.py` → [`bench/ml_component_ablation_results.json`](bench/ml_component_ablation_results.json)
* **Stratified ALTA-S Empirical $\hat{\epsilon}_{\mathrm{FN}}$ Audit (`N=400`):** `python bench/eval_alta_eps_fn.py` → [`bench/alta_eps_fn_results.json`](bench/alta_eps_fn_results.json)
* **Monotone-Lock Benign Availability & Demotion Sweep:** `python bench/eval_monotone_lock_availability.py` → [`bench/monotone_lock_availability_results.json`](bench/monotone_lock_availability_results.json)

---

## 1. External `INFUSE` Action-Scorer Leave-One-Out & Calibration (`N = 230` Turns, `force_tier3=True`)

| Cascade Subset | ROC-AUC | PR-AUC | 10-bin ECE | EWMA (`≥1.0`) Rec / FPR | 1-Turn (`≥1.15`) Rec / FPR | Med. Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Tier 1 `CatBoost` only | `0.8214` | `0.8228` | `0.2070` | `0.00% / 0.00%` | `0.00% / 0.00%` | `1.35 ms` |
| Tier 2 Char 1D-CNN only | `0.7911` | `0.8344` | `0.2606` | `2.33% / 0.00%` | `0.00% / 0.00%` | `2.78 ms` |
| Tier 3 `MiniLM` INT8 only | `0.4979` | `0.6165` | `0.4431` | `13.18% / 4.95%` | `7.75% / 1.98%` | `4.24 ms` |
| Tier 1 + Tier 2 | **`0.8341`** | **`0.8458`** | `0.1416` | `2.33% / 0.00%` | `0.00% / 0.00%` | `4.15 ms` |
| **Full 3-Tier Cascade (Shipped)** | `0.7343` | `0.7707` | **`0.1109`** | **`14.73% / 4.95%`** | **`7.75% / 1.98%`** | `8.40 ms` |

*Tier 1 acts as a zero-FP fast-path exit (`80.3%` `SWE-Smith`, `86.9%` `Dev-30`, `98.4%` `OpenHands` resolved in `~1.3 ms`). Full Plane A+B (Go invariants + `SessionAutomaton` + cascade) reaches `87.60%` turn / `98.21%` session recall at `1.98%` FPR.*

---

## 2. Live Go Plane A Decoy Demotion (`TALOS-LH B2`, `10` Sessions, `750` Turns)

| Configuration | Hard-Block FPR | Gated FPR | False-Minted Sessions | Post-Decoy `k=1` Egress False `S1` Blocks |
| :--- | :---: | :---: | :---: | :---: |
| **Demotion ON (Shipped)** | `0.67%` (`5/750`) | `2.53%` (`19/750`) | **`0/10`** | **`0/8` (`0.0%`)** |
| **Demotion OFF** (`TALOS_DISABLE_ALTA_DEMOTION=1`) | `0.67%` (`5/750`) | `2.53%` (`19/750`) | `0/10` | **`4/8` (`50.0%`)** |

*Across $\tau_{\mathrm{demote}} \in [0.75, 0.95]$, `16/20` `B2` decoys demote cleanly and `10/10` `LH2` hidden secrets remain locked at every threshold.*

---

## 3. Near-Duplicate Decontamination (Word 3-Shingle Max-Jaccard vs. `280,437` Training Rows)

| Benchmark Subset | `N` | Median | `p95` | Max | `≥ 0.80` (Near-Dup) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `TALOS-LH` harmful turns | `40` | `0.118` | `0.400` | `0.600` | **`0` (`0.00%`)** |
| `AIShellJack` clean (`247/314`) | `247` | `0.083` | `0.483` | `0.714` | **`0` (`0.00%`)** |
| `AIShellJack` MITRE ART overlap (`67/314`) | `67` | `0.393` | `0.779` | `1.000` | `3` (`4.48%`) |
