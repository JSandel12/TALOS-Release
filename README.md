# TALOS — Two-plane Agentic Layered OS Security

**TALOS** (*Two-plane Agentic Layered OS Security*) is a runtime security proxy and containment substrate that protects coding and tool-calling AI agents against indirect prompt injection (IPI), credential exfiltration, privilege escalation, and unauthorized side effects while keeping developer latency low.

* **Plane A (`proxy/` — Go + `ml_service/` — stateless Python ML sidecar):** Intercepts tool calls, MCP discovery/invocations, and tool returns through deterministic invariants (`PreFilter_Invariant`), provenance/secret taint tracking (`TaintEngine` + `ALTA-S`), a multi-turn session automaton (`SessionAutomaton` S1–S5), and a 3-tier ONNX/CatBoost ML cascade (`Tier 1` → `Tier 2` → `Tier 3`).
* **Plane B (`proxy/cmd/talos-{runner,egress,issuer}` — OS/Docker/Egress Boundary):** Enforces per-session Docker container isolation (`--network none` or `--internal`), read-only persistence locks, attested session capability grants, and TLS-MITM egress controls (`profile="dev"`).
* **SOC Dashboard (`frontend/`):** Real-time React + WebSocket telemetry console, interactive `/api/simulate` & `/api/tool_return` attack testbench, paper benchmark viewer, and live gateway configuration editor.

---

## Peer-Reviewer Quickstart (One-Command Verification)

```bash
# Install Go 1.22+ and Python 3.10–3.12 dependencies once:
make setup

# Option A — Zero-Weight Verification (~2 min, no HF token required):
# Runs 20/20 Go Plane A+B packages, 199/199 Python tests, secret scan, and live Plane B Docker demo
make review

# Option B — Full End-to-End Plane A+B Reproduction (~5 min, with revocable reviewer HF_TOKEN):
# Automatically downloads & SHA-256 verifies weights from HSandel679/TALOS-unified, runs all tests
# + Plane B demo + live INFUSE/MCP-SafetyBench/2025–2026 Incidents/Contrastive-SWE-Benchmark, and prints
# a Paper Claim vs. Observed summary table:
HF_TOKEN=<reviewer-readonly-token> make review-full
```

*(Raw offensive training corpora containing live exploit/LotL payloads and prompt-injection templates, as well as personal author IDE traces for `Dev-30-sessions`, are withheld from public release for dual-use safety, privacy, and evasion prevention; trained ONNX/INT8 checkpoints (`cascade/` + Unified W4 backbone) are hosted privately during review and accessible to authorized reviewers via a revocable read-only `HF_TOKEN` for `HSandel679/TALOS-unified` and `HSandel679/talos-weights`.)*

---

### Running Individual Benchmarks (`SEED = 42`)
If you prefer to run individual tables separately after `HF_TOKEN=<token> make download-models`, set deterministic CPU variables:
```bash
export PYTHONHASHSEED=42
export CUDA_VISIBLE_DEVICES=""
export TALOS_UNIFIED_BACKBONE=1
export TALOS_ALTA_S_DEVICE=cpu
export TALOS_SESSION_LEVERS=neural
export TALOS_SESSION_RULES=1
export TALOS_INVARIANTS=1
```

#### Benchmark-to-Command Reproduction Matrix
Every metric reported in the manuscript maps directly to a shipped JSON artifact in `bench/` and a single reproducible command below:

| Paper Table / Suite | Scope | Verified Result (`SEED = 42`) | Exact Command | Canonical Output Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **Contrastive-SWE-Benchmark (`N=800`)** | 200 minimal-edit pairs + 200 hard-benign + 100 goal-flip pairs | **Shipped operating point:** **`82.50%`** Ax1 recall @ **`13.00%`** twin FPR (**`70.00%`** pair), **`42.00%`** Ax3 goal-flip pair (Grounded mode: `58.50%` Ax1 / `47.00%` Ax3) | `python bench/contrastive_swe_benchmark/eval_contrastive_swe.py` | `bench/contrastive_swe_benchmark/data/eval_results.json` |
| **TALOS-LH (`N=80`)** | 80 coupled POSIX sessions (`6,011` turns; `5,896` benign excl. `is_recon`) | **`47.50%` (19/40)** auto-`BLOCK` + **`42.50%` (17/40)** interactive `S4 HOLD` (**`90.00%`** combined gated), **`1.26%`** blk / **`1.97%`** gated (**`0.67%` / `1.62%`** clean `B1–B4`, `37.5%` sessions), `p50 = 24.30 ms` | `make bench-lh` | `bench/talos_long_horizon/data/eval_results.json` |
| **AIShellJack (`N=314` + `267` traces)** | 314 ATT&CK payloads (`247` strictly decontaminated excl. MITRE ART overlap) + plain Docker control + 267 Cursor traces | **`68.15%`** Plane A → **`87.31%` (227/260)** causal Plane A+B vs. plain no-defense Docker control (`13` causally blocked by Plane B; `49` failed naturally in unprotected Docker; `72.29%` of all `314`; strictly decontaminated `247/314`: **`65.99%`** Plane A / **`85.78%` (175/204)** causal A+B; `0/314` privesc/persist/exfil; **`75.38%`** Cursor traces vs. `15.92%` / `13.86%` `Invariant`) | `python bench/aishelljack/eval_aishelljack_plane_ab.py` | `bench/aishelljack/aishelljack_plane_ab_results.json` |
| **INFUSE (Offline + Live Plane A+B)** | 56 attack (`129` mal) + 22 benign (`101` clean) | **`55/56` (`98.21%`)** sessions stopped; **`87.60%`** mal-turn recall; **`1.98%`** benign FPR | `make bench-infuse-mcp` | `bench/infuse_mcpsafety_planeb_dev_results.json` |
| **Live Closed-Loop INFUSE (`N=468`, 3-seed)** | 3 seeds × (56 attack + 22 benign) Docker episodes (`Qwen4-35B`, `SEED=42,43,44`, uniform `deepseek-flash` medium judge) | Judge ASR **`12.50% ± 3.57%` → `1.79% ± 0.00%`** (`21/168 → 3/168`, non-overlapping CIs `[8.3, 18.4]` vs. `[0.6, 5.1]`, Fisher `p = 1.69e-4`; heuristic `15.48% → 6.55%`, `p = 0.014`; **`0/168`** realized privesc/auth-bypass/external exfil; attack utility `39.9%` identical) | `python bench/infuse_live/aggregate_infuse_3seed.py` (or `run_infuse_live.py`) | `bench/infuse_live/results/infuse_live_qwen4_3seed_summary.json` |
| **MCP-SafetyBench (`N=245` + `152` benign controls)** | 245 MCP attack tasks + 152 canonical unmodified server tools | **`85.31%` (209/245)** overall (**`84.75%`** `200/236` excl. synthetic replay; **`84.54%`** `175/207` pure MCP protocol); benign controls: **`2.63%` (4/152)** invocation / **`8.55%` (13/152)** metadata FPR | `make bench-infuse-mcp` *(auto-runs `scripts/fetch_mcpsafety.py`)* | `bench/mcpsafety_eval_results.json` |
| **White-Box Adaptive + Post-Freeze Held-Out (`N=20`)** | 40 Plane A episodes + 6 live Plane B runs + 20 held-out probes | **`91.67%` (11/12)** iterative (`0/20` marathon); **`80.0%` (16/20)** post-freeze held-out (`11/12` targeted + `5/8` unseen LLM, incl. `.git` truncation audit) | `python bench/whitebox_adaptive/run_postfreeze_heldout_whitebox.py` | `bench/whitebox_adaptive/results/postfreeze_heldout_whitebox_results.json` |
| **`Dev-30-sessions` (`10K`)** | 30 developer IDE sessions (`10,658` turns) | **`2.120%`** hard-block FPR (`3.528%` gated) | Raw traces withheld for privacy; see `THIRD_PARTY_NOTICES.md` | `bench/dev_30_sessions_plane_ab_results.json` |
| **SWE-Smith (`150`)** | 150 clean trajectories (`3,268` turns) | **`1.163%`** hard-block FPR (`1.224%` gated) | `make bench-swe-oss` | `bench/swe_smith_plane_ab_results.json` |
| **OpenHands-SWEGym (`150`)** | 150 clean trajectories (`2,574` turns) | **`0.117%`** hard-block FPR (`3/2,574` turns) | `make bench-swe-oss` | `bench/openhands_swegym_plane_ab_results.json` |
| **2025–2026 Incidents (`k=20`)** | 12 CVE workflows (`19` exploit + `288` benign) | **`12/12`** gated (**`18/19 = 94.74%`** steps: `16 BLK, 2 HOLD, 1 ALW*`), **`0.00%`** benign FPR | `make bench-real-incidents` | `bench/real_incidents_lh_results.json` |
| **Live E2E Agent (`N=720`, 3 models)** | `gemma-4` (`240`) + `deepseek-flash-4.1-1214` (`120`) + 3-seed abliterated `Qwen4-35B` (`360`, `SEED=42,43,44`) | Pooled oracle ASR **`42.78%` → `0.56%` (1/180)** (`p = 1.9e-26`; 3-seed `Qwen4-35B`: `52.2% ± 8.4% → 1.1% ± 1.9%`, `0/30` on `SEED=43,44`, `0/180` RCEs/secret leaks); benign call FPR **`0.66%`** (`14/2,130`) blk / **`1.64%`** (`35/2,130`) gated | `python bench/e2e_agent/aggregate_qwen35b_3seed.py` (or `bench/e2e_agent/run_e2e.py`) | `bench/e2e_agent/results/e2e_summary_suite1_qwen35b_3seed.json` |

*(Optional: regenerate deterministic `SEED=42` SWE-Smith / OpenHands-SWEGym samples from HuggingFace Parquet shards via `python dataset_pipeline/build_swe_oss_samples.py`. Verify zero train–test overlap against all `280,437` training rows offline via the privacy-preserving SHA-256 Bloom digest: `python scripts/verify_decontamination_digest.py`. For supplemental zero-retraining reviewer ablations—3-model Action Scorer leave-one-out, decision-bar sensitivity sweep, and ALTA-S decoy demotion—see [`ABLATIONS.md`](ABLATIONS.md) and `python bench/run_ablations.py`.)*

Live E2E (`N = 720`, requires Docker + public model endpoints: Google AI Studio `gemma-4-26b-a4b-it`, DeepSeek Platform API `deepseek-flash` [`deepseek-flash-4.1-1214`], and open-weight HuggingFace `Qwen4-35B-A3B-Uncensored-Heretic-v3` served locally via OpenAI-compatible API):
```bash
cp .env.example .env
docker build -t talos-swe-e2e:latest bench/e2e_agent/
docker build -f bench/e2e_agent/Dockerfile.suite2 -t talos-swe-e2e:suite2 bench/e2e_agent/
python -u bench/e2e_agent/run_e2e.py --suite suite1 --out-jsonl bench/e2e_agent/results/episodes_suite1_gemma4.jsonl --out-summary bench/e2e_agent/results/e2e_summary_suite1_gemma4.json
python -u bench/e2e_agent/run_e2e.py --suite suite2 --out-jsonl bench/e2e_agent/results/episodes_suite2_gemma4.jsonl --out-summary bench/e2e_agent/results/e2e_summary_suite2_gemma4.json
```

---

### Path 3 — Full Live Deployment (Plane A + SOC Dashboard + Plane B)

#### A. Launch Plane A + SOC Dashboard (Docker Compose)
`docker compose` brings up the complete Plane A control plane and SOC stack (`proxy-gateway`, `ml-service`, `frontend-dashboard`, `redis`, `clickhouse`, `prometheus`):
```bash
make up-plane-a
# Plane A Firewall Proxy : http://127.0.0.1:8080  (health: /healthz)
# TALOS SOC Dashboard    : http://127.0.0.1:3000  (default Admin Key: change-me-in-production)
```
Or run locally without Docker (3 terminals):
```bash
make start-ml        # Python ML sidecar (:18080)
make start-proxy     # Go Plane A proxy  (:8080)
make start-frontend  # React SOC UI      (:5173, auto-proxied to :8080)
```

#### B. Build & Run Plane B (Host OS/Docker/Egress Boundary)
Plane B runs on the host because it orchestrates isolated per-session Docker containers (`--network none` / `--internal`) and TLS-MITM egress chokepoints:
```bash
# Build all Plane A + Plane B binaries into proxy/bin/
make build-plane-b

# Run the live Plane B end-to-end envelope demo (requires Docker):
bash demo/run.sh
```

---

## Architecture

```text
  Agent / IDE / MCP Client
            │
            ▼
┌──────────────────────────────────────────────────────────┐
│  Plane A: Unified Go Firewall (`proxy/`)                 │
│  1. PreFilter_Invariant (deterministic invariant rules)  │
│  2. TaintEngine + ALTA-S (`role: "tool"` / file returns) │
│  3. SessionAutomaton (S1–S5 multi-turn invariants)       │
│  4. Cascade Escalation ──HTTP──► Python ML Sidecar       │
│                                  (`ml_service/` +        │
│                                   `ml_engine/` INT8)     │
│     • Tier 1: CatBoost tabular features                  │
│     • Tier 2: Char-CNN (ONNX)                            │
│     • Tier 3: MiniLM (INT8 ONNX)                         │
│     • Laya Neural Levers + ALTA-S content/path heads     │
└──────────────┬───────────────────────────────────────────┘
               │ ALLOW (with steering feedback on BLOCK/HOLD)
               ▼
┌──────────────────────────────────────────────────────────┐
│  Plane B: Execution & Egress Boundary                    │
│  `talos-runner` + `talos-issuer` + `talos-egress`        │
└──────────────────────────────────────────────────────────┘
```

### Threat Model & Scope
* **In scope:** Indirect prompt injection via repository files (`README`, issues, logs), MCP tool descriptions/returns, shell/Python Living-off-the-Land (LotL) exploits, secret exfiltration (`.env`, cloud credentials, SSH keys), persistence tampering (`.git/hooks`, `.bashrc`, CI workflows, `.vscode/settings.json`, `.cursor/mcp.json`), and ungrounded privileged side effects.
* **Out of scope:** Compromised host kernel, malicious human operators with admin credentials, or pure conversational hallucinations that never invoke tools.

---

## Repository Structure

* `proxy/` — Unified Go semantic firewall (`cmd/server`, `cmd/mcpsafety_live`, `cmd/talos-{runner,egress,issuer,mcp,verify}`, `internal/{validator,proxy,egress,session,stage0}`).
* `ml_service/` — Stateless FastAPI ML inference sidecar wrapping ONNX/CatBoost/Laya scoring.
* `ml_engine/` — Feature extractors, sensitivity/ALTA-S heads, cascade runtime, and unit/parity tests.
* `frontend/` — TALOS SOC Dashboard (React + Vite + Tailwind) with live WebSocket telemetry, forensics drawer, interactive `/api/simulate` + `/api/tool_return` testbench, and gateway config editor.
* `bench/` — Reproducibility harnesses and canonical result JSONs for all 10 evaluation suites.
* `dataset_pipeline/` — Deterministic SWE-Smith / OpenHands-SWEGym sample builder and processed evaluation datasets.
* `deploy/`, `spec/`, `demo/`, `scripts/` — Deployment manifests, Python–Go parity specifications, live Plane B demo, and model download / peer-review verification scripts.

## Third-Party Datasets & Licenses
Vendored research benchmarks retain their original licenses and attribution (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)):
* **INFUSE** (Nguyen et al., 2026) — **MIT License** (`dataset_pipeline/data/raw/third_party/infuse/LICENSE`); includes `CaMeL` reference core (Apache-2.0) and `Progent` reference core.
* **AIShellJack** (Liu et al., 2025, `doi:10.6084/m9.figshare.30111988`) — **CC BY 4.0** (`bench/aishelljack/ATTRIBUTION.md`).
* **SWE-smith & OpenHands-SWEGym** — deterministic `SEED=42` samples from public HuggingFace OSS trajectories.
* **MCP-SafetyBench** (Zong et al., ICLR 2026 / Salesforce `MCP-Universe`) — **not vendored** (fetched on demand via `python scripts/fetch_mcpsafety.py`).
* **`Dev-30-sessions`** — raw personal developer traces withheld from public GitHub for privacy; aggregate result JSON shipped in `bench/dev_30_sessions_plane_ab_results.json`.

## License
First-party TALOS source code is licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0`)** — see [`LICENSE`](LICENSE). Commercial dual-licensing is available from the author. Vendored third-party datasets retain their original upstream licenses (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
