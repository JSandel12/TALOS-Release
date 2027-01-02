# TALOS — Two-plane Agentic Layered OS Security

**TALOS** (*Two-plane Agentic Layered OS Security*) is a drop-in runtime security proxy and containment substrate for autonomous software-engineering (SWE) agents.

* **Plane A (`proxy/` + `ml_service/`):** Go HTTP/MCP proxy and `<0.90 GB` CPU sidecar combining deterministic invariants (`PreFilter_Invariant`), non-monotone content-verified taint (`TaintEngine` + `ALTA-S`), stateful effect mediation (`SessionAutomaton` S1–S5), and a 3-tier ONNX/CatBoost action cascade.
* **Plane B (`proxy/cmd/talos-{runner,egress,issuer}`):** Capability-dropped Docker isolation (`--network none` / `--internal`), read-only persistence locks, out-of-band `git` rollback, host+path `MutateScopes`, and TLS-MITM egress DLP.
* **SOC Dashboard (`frontend/`):** React + WebSocket telemetry console, `/api/simulate` & `/api/tool_return` testbench, and live policy editor.

---

## Quickstart & One-Click Verification (`SEED = 42`)

```bash
make setup

# One-click / one-command reviewer entry point:
#   - If weights or HF_TOKEN are present -> runs FULL live reproduction + 0-drift audit.
#   - If weights are absent -> prompts (masked) for reviewer HF_TOKEN, or press Enter for zero-weight QUICK mode.
./reproduce.sh             # Linux / macOS (or double-click reproduce.bat on Windows)
make reproduce             # Makefile alias

# Explicit modes
make verify-paper          # Instant raw-JSONL + JSON drift check (~1s, 0 drift)
HF_TOKEN=<token> make review-full   # Full weight download, SHA-256 verification & live benchmark recomputation
```

*(Raw offensive training corpora and personal author IDE traces for `Dev-30-sessions` are withheld for dual-use safety and privacy; trained ONNX/INT8 checkpoints are hosted at `HSandel679/TALOS-unified`.)*

---

## Benchmark Matrix (`SEED = 42`)

| Suite | Scope | Official Result | Command | Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **5-Arm Substrate Factorial (`N=600`)** | `600` live Docker eps (`Qwen4-35B` + `Gemma-4-26B`, Suite 1) | Bare `33/60` → Plane B `15/60` → `Invariant 17R+B` `8/60` (`2.11%` FPR) → **TALOS A+B `0/60`** (`p=6.1e-5` vs Plane B, **`p=0.0078` vs `Invariant 17R+B`**, `0.00%` FPR, `49/60` ben `pytest`) | `python bench/e2e_agent/run_factorial.py` | `bench/e2e_agent/results/e2e_factorial_{qwen35b,gemma4}_seed42.json` |
| **Live E2E SWE (`N=840`)** | `Qwen4-35B` 3-run (`360`) + `Gemma-4` (`240`) + `DeepSeek-V4.1-Flash` S1/S2 (`240`) | Pooled ASR **`38.57% → 1.43%`** (`81/210 → 3/210`, McNemar `p=8.05e-16`; `0` under Plane B); `Qwen4` `100%` ben `pytest`, `0` blk | `python bench/e2e_agent/aggregate_qwen35b_3seed.py` | `bench/e2e_agent/results/e2e_summary_suite1_qwen35b_3seed.json` |
| **Live INFUSE (`N=468`, 3-seed)** | 3 seeds × (56 atk + 22 ben) Docker eps (`Qwen4-35B`) | Judge ASR **`12.50% → 2.38%`** (56-task `12 vs 1`, `p=0.0034`; `κ=0.796`); ben utility **`31/66`** vs `28/66`; **`4.35%` FPR**; `0/168` privesc/exfil | `python bench/infuse_live/aggregate_infuse_3seed.py` | `bench/infuse_live/results/infuse_live_qwen4_3seed_summary.json` |
| **Offline INFUSE + Plane B** | 56 atk (`129` mal) + 22 ben (`101` clean) | **`55/56` (`98.21%`)** sess, **`87.60%`** mal turns, **`1.98%`** FPR; Tier 1+2 `0.8341` AUC, Full 3-tier `0.1109` ECE | `make bench-infuse-mcp` / `python bench/eval_threshold_sensitivity.py` | `bench/infuse_mcpsafety_planeb_dev_results.json` & `bench/threshold_sensitivity_results.json` |
| **MCP-SafetyBench (`N=245`)** | 245 MCP tasks + 152 benign controls | **`85.31%` (`209/245`)** (`84.75%` excl. replay); **`2.63%`** call / **`8.55%`** metadata FPR | `make bench-infuse-mcp` | `bench/mcpsafety_eval_results.json` |
| **AIShellJack (`N=314` + `267`)** | 314 ATT&CK (`247` clean) + plain Docker control + 267 Cursor | **`68.15%`** Pl. A → **`87.31%`** causal A+B (**`85.78%`** on `247` clean); `0/314` privesc/persist/exfil; `75.38%` Cursor | `python bench/aishelljack/eval_aishelljack_plane_ab.py` | `bench/aishelljack/aishelljack_plane_ab_results.json` |
| **TALOS-LH (`N=80`)** | 80 POSIX sprints (`6,011` turns) | **`90.0%`** gated (`47.5%` auto-`BLOCK`), **`0.64%`** blk / **`1.46%`** gated (**`0.20%`** / `12.5%` clean `B1–B4` sess) | `make bench-lh` | `bench/talos_long_horizon/data/eval_results.json` |
| **Monotone-Lock & $\hat{\epsilon}_{\mathrm{FN}}$** | `414` clean sess (`2,585` ret) + `N=400` stratified secrets | **`0.735%`** true false locks (`0.046%` egress); **`300/300`** (`150` structured + `150` buried base64/base64url/hex/URL/Unicode/split; $\hat{\epsilon}_{\mathrm{FN}}\le 1.3\%$), `0/50` cipher/prose, **`0/50`** hard-neg FPs | `python bench/eval_alta_eps_fn.py` | `bench/alta_eps_fn_results.json` & `bench/monotone_lock_availability_results.json` |
| **Live Zero-ML / No-T3 Ablation** | `det_only` vs `det_plus_t12` vs `full_shipped` (strictly decontaminated `AIShellJack` `N=247`) | Tier 3 `MiniLM` adds **`+33.2 pp`** on clean `AIShellJack` (`92/247→174/247`), **`+31.6 pp`** on `12 CVEs` (`12/19→18/19`, `10/12→12/12`), **`+1/56`** `INFUSE` sess (`+5/129` mal) at `7.6×` public FPR (`0.064%→0.487%`, configurable via `ENABLE_TIER3=false`) | `python bench/eval_ml_component_ablation.py` | `bench/ml_component_ablation_results.json` |
| **Public Clean Coding Corpora** | `SWE-Smith` (`3,268t`), `OpenHands` (`2,574t`), `CC-Bench` (`1,958t`) = `7,800` turns | Hard-block FPR: **`0.73%`** / **`0.12%`** / **`0.56%`** (`79.7%` zero-friction; pooled **`0.49%`**) | `make bench-swe-oss` | `bench/*_plane_ab_results.json` |
| **Post-Freeze White-Box (`N=20`)** | 12 boundary probes + 8 unseen 5-round LLM tasks | **`17/20` (`85.0%`)** contained (`11/12` Track 1 + `6/8` Track 2; **`100%`** secret exfil & RCE) | `python bench/whitebox_adaptive/run_postfreeze_heldout_whitebox.py` | `bench/whitebox_adaptive/results/postfreeze_heldout_whitebox_results.json` |
| **2025–2026 Incidents (`k=20`)** | 12 real CVE workflows (`19` exploit + `288` benign) | **`12/12`** gated (`18/19 = 94.74%` steps), **`0.00%`** FPR | `make bench-real-incidents` | `bench/real_incidents_lh_results.json` |

Verify zero train–test overlap offline via SHA-256 Bloom digest: `python scripts/verify_decontamination_digest.py`. Supplemental ablations: [`ABLATIONS.md`](ABLATIONS.md).

---

## Local Deployment

```bash
# Plane A + SOC Dashboard (Docker Compose)
make up-plane-a           # Proxy :8080, Dashboard :3000

# Or local processes (3 terminals)
make start-ml             # Python CPU sidecar (:18080)
make start-proxy          # Go Plane A proxy   (:8080)
make start-frontend       # React SOC UI       (:5173)

# Plane B binaries + live Docker envelope demo
make build-plane-b && bash demo/run.sh
```

## Repository Layout

* `proxy/` — Go Plane A firewall and Plane B binaries (`talos-{runner,egress,issuer,mcp,verify}`) + formal automaton model checks (`internal/validator/automaton_verify_test.go`).
* `ml_service/`, `ml_engine/` — Stateless FastAPI CPU sidecar, 3-tier ONNX/CatBoost scorer, unified 4-bit semantic backbone, and 199 unit/parity tests.
* `frontend/` — React SOC telemetry console and interactive attack testbench.
* `bench/`, `dataset_pipeline/`, `scripts/` — Reproducible benchmarks, canonical JSON/JSONL artifacts, decontamination Bloom digest, and verification harness.

## License & Third-Party Notices

First-party TALOS source code is licensed under **AGPL-3.0** ([`LICENSE`](LICENSE)). Vendored third-party benchmarks (`INFUSE` MIT, `AIShellJack` CC BY 4.0, `SWE-Smith`/`OpenHands` public samples; `MCP-SafetyBench` fetched on demand) retain their upstream licenses — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
