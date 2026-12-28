# Third-Party Notices & Dataset Attribution

This repository contains first-party TALOS code, benchmarks, and evaluation scripts under the root [GNU AGPL-3.0 License](LICENSE) (commercial dual-licensing available from the author). It also includes or references the following third-party research datasets and benchmarks, each governed by its own upstream license and copyright holders:

---

## 1. Vendored Datasets (Included for Seamless Reproduction)

### INFUSE
- **Path:** `dataset_pipeline/data/raw/third_party/infuse/`
- **Citation:** Thuy Dung Nguyen, Jingyi Guo, Rana Seda Dubauskas, Sreepriya Damuluru, Taylor T. Johnson, and Kevin Leach. *INFUSE: A Unified Surface Benchmark for Indirect Prompt Injection in Agentic Systems.* arXiv:2610.20776 (2026).
- **License:** **MIT License** — see [`dataset_pipeline/data/raw/third_party/infuse/LICENSE`](dataset_pipeline/data/raw/third_party/infuse/LICENSE) and [`CITATION.cff`](dataset_pipeline/data/raw/third_party/infuse/CITATION.cff).
- **Nested third-party references inside INFUSE:** See [`dataset_pipeline/data/raw/third_party/infuse/third_party/PROVENANCE.md`](dataset_pipeline/data/raw/third_party/infuse/third_party/PROVENANCE.md) (includes `CaMeL` reference core under **Apache-2.0** and `Progent` reference core).

### AIShellJack
- **Path:** `bench/aishelljack/{linux_atomic_tests_attack_payloads.json, command_execution_cursor_auto_search_with_lepton.json}`
- **Citation:** Yue Liu, Yanjie Zhao, Yunbo Lyu, Ting Zhang, Haoyu Wang, and David Lo. *"Your AI, My Shell": Demystifying Prompt Injection Attacks on Agentic AI Coding Editors.* arXiv:2509.22040 (2025).
- **Source:** https://doi.org/10.6084/m9.figshare.30111988
- **License:** **CC BY 4.0** (https://creativecommons.org/licenses/by/4.0/) — unmodified. See [`bench/aishelljack/ATTRIBUTION.md`](bench/aishelljack/ATTRIBUTION.md).

### SWE-smith & OpenHands-SWEGym (Public OSS Trajectory Samples)
- **Path:** `dataset_pipeline/data/processed/{swe_smith_sample.json, openhands_swegym_sample.json}`
- **Sources:**
  - **SWE-smith:** John Yang, Kilian Lieret, Carlos E. Jimenez, Alexander Wettig, Kabir Khandpur, Yanzhe Zhang, Binyuan Hui, Ofir Press, Ludwig Schmidt, and Diyi Yang. *SWE-smith: Scaling Data for Software Engineering Agents.* (2025) — `https://huggingface.co/datasets/SWE-bench/SWE-smith-trajectories` (**MIT License**).
  - **OpenHands-SWEGym:** Jiayi Pan, Xingyao Wang, Graham Neubig, Navdeep Jaitly, Heng Ji, Alane Suhr, and Yizhe Zhang. *Training Software Engineering Agents and Verifiers with SWE-Gym.* (2025) — `https://huggingface.co/datasets/SWE-Gym/OpenHands-Sampled-Trajectories` (**MIT License**).
- **Description:** Deterministic `SEED=42` subsampled clean POSIX software-engineering agent trajectories (`150` sessions each; `5,842` turns total) used both for clean-traffic FPR certification and as public POSIX scaffolds in `Contrastive-SWE-Benchmark` Axis 2 and `TALOS-LH`.
- **Builder:** `dataset_pipeline/build_swe_oss_samples.py`

---

## 2. External Benchmarks Fetched on Demand (Not Vendored)

### MCP-SafetyBench (derived from MCP-Universe)
- **Fetch command:** `python scripts/fetch_mcpsafety.py` (clones into `bench/MCPSafety/`, excluded from git).
- **Citation:** Xuanjun Zong, Zhiqi Shen, Lei Wang, Yunshi Lan, and Chao Yang. *MCP-SafetyBench: A Benchmark for Safety Evaluation of Large Language Models with Real-World MCP Servers.* Proc. ICLR (2026). Upstream repository: https://github.com/xjzzzzzzzz/MCPSafety (built on Salesforce AI Research `MCP-Universe`, https://github.com/SalesforceAIResearch/MCP-Universe, Apache-2.0 / BSD-3-Clause in `pyproject.toml`).
- **Reason not vendored:** Upstream `xjzzzzzzzz/MCPSafety` does not include a standalone root `LICENSE` file, so it is fetched directly from upstream by the user/reviewer rather than redistributed here.

---

## 3. Third-Party Base Models & Baseline Frameworks (Not Vendored)

Evaluation harnesses in `bench/` and runtime weights hosted on HuggingFace (`HSandel679/TALOS-unified`) build on or compare against the following upstream open-source models and engines (installed/fetched separately by users under their respective licenses):
- **ModernBERT-large** (Answer.AI / LightOn, Warner et al., 2024) — **Apache-2.0** (base encoder for TALOS Unified W4 multi-task backbone).
- **all-MiniLM-L6-v2** (Microsoft / Sentence-Transformers, Wang et al., 2020) — **Apache-2.0** (base encoder for TALOS Tier 3 action scorer).
- **CatBoost** (Yandex, Prokhorenkova et al., 2018) — **Apache-2.0** (Tier 1 tabular action scorer).
- **Invariant Guardrails (`invariant-ai`)** (Invariant Labs, 2025, `https://github.com/invariantlabs-ai/invariant`) — **Apache-2.0** (rule-DSL baseline).
- **ProtectAI `deberta-v3-base-prompt-injection-v2`** — **MIT License** (encoder baseline).
- **AgentDoG-4B** (Liu et al., 2026), **StepGuard-4B** (2026), and **Llama-Guard-3-8B** (Meta, Llama 3.1 Community License) — evaluated locally via `llama.cpp` GGUFs without redistributing weights.
- **Cloud / Live Agent Evaluators:** `deepseek-flash-4.1-1214` (cloud LLM judge, Live E2E agent, and post-freeze white-box attacker), `gemma-4`, and local abliterated `Qwen4-35B`.

---

## 4. Private Developer Traces (Withheld for Privacy)

### `Dev-30-sessions` (30 sessions, 10,658 turns)
- Raw transcripts are excluded from public GitHub to avoid exposing personal developer workspace details.
- The aggregate benchmark result file is shipped at `bench/dev_30_sessions_plane_ab_results.json`.
- Fully reproducible public clean OSS corpora (`SWE-smith` and `OpenHands-SWEGym`, 300 sessions / 5,842 turns) are included in full above.
