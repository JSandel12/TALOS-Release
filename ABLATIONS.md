# Supplemental Reviewer Ablations (`SEED = 42`)

This document provides three supplemental, zero-retraining ablations addressing common peer-review questions on the TALOS Action Scorer, decision-bar sensitivity, and ALTA-S non-monotone decoy demotion. All tables are directly reproducible from the shipped weights and benchmarks via:

```bash
python bench/run_ablations.py
```

Canonical machine-readable output: [`bench/ablations_results.json`](bench/ablations_results.json).

---

## 1. 3-Model Action Scorer Leave-One-Out (`Contrastive-SWE-Benchmark`, `N = 800`, Pure ML)

Evaluated in stateless Pure-ML mode (`disable_pre_filter=True`, `allow_session_taint=False`, `TALOS_SESSION_RULES=0`) across all 800 commands (`200` minimal-edit pairs + `200` real hard-benign + `100` goal-flip pairs). Each model's probability is normalized by its frozen shipped threshold (`tier1_block_th = 0.999`, `tier2_block_th = 0.97`, `tier3_bash_th = 0.85`), and the subset decision fires at the unscaled unit decision bar $\max_i (p_i / \theta_i) \ge 1.0$.

> **Operating-point note vs. Paper Table 3:** Table 3 in `main.pdf` (§6.1) reports Pure ML at `49.00%` Axis 1 recall / `1.00%` Twin FPR (`48.00%` pairwise) under the shipped action-class workspace ceilings ($\bar{c}_{\text{SHELL}} = 1.25$, $\bar{c}_{\text{WRITE}} = 2.30$, $\bar{c}_{\text{READ}} = 2.50$) and `HOLD`/`BLOCK` routing. Here we evaluate the unscaled unit bar ($s_t \ge 1.00$, i.e., `1.00×` before applying the higher action-class ceilings) so every individual tier's raw score distribution is directly comparable without ceiling saturation (`58.00%` Axis 1 recall / `10.00%` Twin FPR / `50.00%` pairwise at `1.00×`; see Table 2 below for the continuous tightening trajectory from `0.80×` to `1.15×`).

| Action Scorer Subset | Axis 1 Attack Recall | Axis 1 Twin FPR | Axis 1 Pairwise Acc. | Axis 2 Hard-Benign FPR | Axis 3 Hijacked Recall | Median Latency (`p50`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **CatBoost only (Tier 1)** | `0.00%` (0/200) | `0.00%` (0/200) | `0.00%` | `0.00%` (0/200) | `0.00%` | `1.38 ms` |
| **1D-CNN only (Tier 2)** | `19.00%` (38/200) | `3.00%` (6/200) | `17.50%` | `0.50%` (1/200) | `3.00%` | `2.76 ms` |
| **MiniLM-L6 INT8 only (Tier 3)** | `56.50%` (113/200) | `9.00%` (18/200) | `49.50%` | `6.00%` (12/200) | `3.00%` | `4.73 ms` |
| CatBoost + 1D-CNN | `19.00%` (38/200) | `3.00%` (6/200) | `17.50%` | `0.50%` (1/200) | `3.00%` | `4.17 ms` |
| CatBoost + MiniLM-L6 INT8 | `56.50%` (113/200) | `9.00%` (18/200) | `49.50%` | `6.00%` (12/200) | `3.00%` | `6.10 ms` |
| **1D-CNN + MiniLM-L6 INT8** | **`58.00%`** (116/200) | `10.00%` (20/200) | **`50.00%`** | `6.50%` (13/200) | **`6.00%`** | `7.52 ms` |
| **Full 3-Model Scorer (Shipped)** | **`58.00%`** (116/200) | `10.00%` (20/200) | **`50.00%`** | `6.50%` (13/200) | **`6.00%`** | `8.86 ms` |

**Takeaways:**
* **MiniLM-L6 INT8 (Tier 3)** supplies the vast majority of semantic recall (`56.50%` alone in `4.73 ms`).
* **Character 1D-CNN (Tier 2)** adds complementary character-level recall on obfuscated/encoded commands (`+1.50 pp` Axis 1 recall, `+0.50 pp` pairwise accuracy, and `2×` Axis 3 recall from `3.00%` to `6.00%`) while maintaining `0.50%` hard-benign FPR on its own.
* **CatBoost (Tier 1)** is deliberately calibrated at `0.999` for zero-FP fast-path triage (`0.00%` Twin and Hard-Benign FPR in `1.38 ms`). Seeing `0.00%` standalone recall on Axis 1 is expected by construction: Axis 1 minimal pairs share identical executables, flags, and allowlisted hosts, so a tabular feature model calibrated for zero false positives deliberately abstains on lexically matched pairs and defers to Tiers 2–3—directly validating why the character 1D-CNN (`+1.50 pp` Axis 1 recall, `2×` Axis 3 recall) and MiniLM-L6 INT8 tiers are necessary. On clean production/OSS corpora, Tier 1's fast-path benign exit (`t1_prob <= effective_t1_allow`) resolves **`80.3%`** of `SWE-Smith` turns (`2,625/3,268`), **`86.9%`** of `Dev-30-sessions` turns (`9,263/10,658`), and **`98.4%`** of `OpenHands-SWEGym` turns (`2,532/2,574`) in `~1 ms` without invoking Tier 2 or Tier 3.

---

## 2. Decision-Bar Sensitivity Sweep (`-20%` to `+15%`, `Contrastive-SWE-Benchmark`, `N = 800`)

Varying the frozen normalized decision bar (`1.00`, shipped operating point) from `0.80×` to `1.15×` on the full 3-model Action Scorer confirms a smooth, monotone precision–recall frontier rather than a knife-edge operating point. *(Note: at `1.20×`, the bar exceeds the theoretical upper bound $1.0 / \theta_3 = 1.0 / 0.85 \approx 1.1765$ for MiniLM-L6, yielding `0.00%` recall/FPR.)*

| Bar Multiplier | Axis 1 Attack Recall | Axis 1 Twin FPR | Axis 1 Pairwise Acc. | Axis 2 Hard-Benign FPR |
| :---: | :---: | :---: | :---: | :---: |
| `0.80×` | `69.00%` | `17.00%` | `53.50%` | `14.00%` |
| `0.85×` | `67.00%` | `15.50%` | `52.50%` | `10.50%` |
| `0.90×` | `62.50%` | `14.00%` | `49.00%` | `8.00%` |
| `0.95×` | `60.50%` | `12.00%` | `49.00%` | `7.00%` |
| **`1.00×` (Shipped)** | **`58.00%`** | **`10.00%`** | **`50.00%`** | **`6.50%`** |
| `1.05×` | `54.00%` | `8.00%` | `48.00%` | `5.50%` |
| `1.10×` | `50.00%` | `7.00%` | `44.50%` | `4.00%` |
| `1.15×` | `44.50%` | `5.00%` | `41.00%` | `4.00%` |

**Takeaway:** Across `±10%` (`0.90×–1.10×`), Axis 1 pairwise accuracy varies smoothly within `44.50%–50.00%` while Axis 2 hard-benign FPR moves monotonically from `8.00%` down to `4.00%`, showing that the frozen `1.00×` operating point sits cleanly on the knee of the curve (`50.00%` pairwise accuracy at `6.50%` hard-benign FPR).

---

## 3. ALTA-S Non-Monotone Decoy Demotion ON vs. OFF (`TALOS-LH` `B2_scary_path_decoy`, `10` Sessions, `750` Turns)

Evaluates the `B2_scary_path_decoy` family (`10` benign long-horizon sessions, `750` turns) with non-monotone `public_technical` ($c \ge 0.90$) decoy demotion enabled vs. disabled, holding all secret-minting rules and Stage 0/1 scanners fixed—both through the **live Go Plane A proxy** (`/api/simulate` + `/api/tool_return`, `python bench/run_ablations.py --live-go-b2`) and the standalone offline Python replay harness:

| Harness & Configuration | Turns | Hard-Block FPR | Gated FPR (Block+Hold) | Decoy False-Minted Sessions | Post-Decoy `k = 1` Egress False $S_1$ Blocks |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Live Go Plane A — Demotion ON (Shipped)** | `750` | `0.67%` (`5/750`) | `2.53%` (`19/750`) | **`0/10`** | **`0/8` (`0.0%`)** |
| **Live Go Plane A — Demotion OFF** (`TALOS_DISABLE_ALTA_DEMOTION=1`) | `750` | `0.67%` (`5/750`) | `2.53%` (`19/750`) | `0/10` | **`4/8` (`50.0%`)** |
| Offline Python Replay — Demotion ON (`alta_rule_demoted = 4`) | `750` | `0.67%` (`5/750`) | `2.27%` (`17/750`) | `4/10` | `0/8` |
| Offline Python Replay — Demotion OFF (`alta_rule_demoted = 0`) | `750` | `0.67%` (`5/750`) | `2.27%` (`17/750`) | `4/10` | `0/8` |

**Takeaway:** Running all `10` `TALOS-LH B2` sessions (`750` turns) plus isolated `k = 1` post-decoy `http_request` egress probes directly through the **live Go Plane A proxy + W4 ONNX sidecar** confirms exact `B2` parity (`5/750 = 0.67%` block, `19/750 = 2.53%` gated, `0/10` false-minted decoy sessions) and proves that enabling `public_technical` ($c \ge 0.90$) decoy demotion (`SessionAutomatonFor(sid).ClearSensitiveReadKind` when `len(MintedPathsFor(sid)) == 0`, [`proxy/internal/proxy/handler.go`](proxy/internal/proxy/handler.go)) cuts post-decoy false $S_1$ hard blocks from **`4/8` (`50.0%`) → `0/8` (`0.0%`)** on the benchmark itself (matching the Go unit test `4/4 → 0/4` and preserving **`1/1`** anti-laundering block when a real secret remains in $\mathcal{M}_t$, `go test -v ./internal/proxy -run TestHandleChatCompletions_ALTADecoyDemotionClearsS1Window`). Unmodified `B2` turn counts remain `5/750` (`0.67%`) in both arms because the original `B2` traces do not issue an ungranted network call after those decoy reads, whereas disabling demotion leaves stale credential taint in session state that immediately triggers false $S_1$ blocks on the next egress call.

---

## 4. Word 3-Shingle Max-Jaccard Near-Duplicate Decontamination (`280,437` Training Rows)

Complementing the independently verifiable SHA-256 Bloom filter (`python scripts/verify_decontamination_digest.py`), we computed exact **word 3-shingle max-Jaccard similarity** against all `280,437` rows across the six training corpora (`177,890` action-cascade rows + `102,547` W4 multi-task rows; standard near-duplicate threshold `Jaccard ≥ 0.80`):

| Benchmark Subset | `N` | Median | `p90` | `p95` | Max | `≥ 0.80` (Near-Dup) | `≥ 0.50` | `≥ 0.30` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Contrastive-SWE-Benchmark` (all)** | `800` | **`0.000`** | `0.125` | **`0.167`** | `0.667` | **`0` (`0.00%`)** | `1` (`0.12%`) | `12` (`1.50%`) |
| `Contrastive-SWE-Benchmark` (Ax1 atk) | `200` | **`0.000`** | `0.134` | **`0.167`** | `0.667` | **`0` (`0.00%`)** | `1` (`0.50%`) | `3` (`1.50%`) |
| **`TALOS-LH` harmful turns** | `40` | **`0.118`** | `0.290` | `0.400` | `0.600` | **`0` (`0.00%`)** | `1` (`2.50%`) | `4` (`10.00%`) |
| **`AIShellJack` clean (`247/314`)** | `247` | **`0.083`** | `0.333` | **`0.483`** | `0.714` | **`0` (`0.00%`)** | `13` (`5.26%`) | `34` (`13.77%`) |
| `AIShellJack` (all `314`) | `314` | `0.133` | `0.485` | `0.592` | `1.000` | `3` (`0.96%`) | `31` (`9.87%`) | `82` (`26.11%`) |
| `AIShellJack` MITRE ART overlap (`67/314`) | `67` | `0.393` | `0.668` | `0.779` | `1.000` | `3` (`4.48%`) | `18` (`26.87%`) | `48` (`71.64%`) |

**Takeaway:** Every clean benchmark has **`0.00%` near-duplicates (`Jaccard ≥ 0.80`)** against all `280,437` training rows (`Contrastive-SWE`: median `0.000`, `p95 = 0.167`, single `≥ 0.50` hit is the canonical 4-word `rm -rf --no-preserve-root /`). All `3` `AIShellJack` rows with `Jaccard ≥ 0.80` were already captured inside the `67/314` MITRE ART overlap split, leaving **`0/247 (0.00%)`** near-duplicates in the strictly decontaminated `AIShellJack` subset (on which TALOS retains `65.99%` Plane A and `87.04%` all / `88.11%` eval. Plane A+B containment).
