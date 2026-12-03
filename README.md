# SentinelLLM

**Adaptive Trust-Hierarchy-Based Security Gateway for RAG-Based Large Language Model Applications**

SentinelLLM (`research/sentinel-llm-v2`) is a scientifically reproducible security-gateway research framework built around one authoritative inspection pipeline (`SentinelGateway`) to test whether **adaptive risk routing** combined with an explicit **instruction-hierarchy trust model** (`System > Developer > User > Third-party`) improves security-efficiency trade-offs relative to unguarded (`Condition A`) and always-on (`Condition B`) baselines.

> **Current Research Status (`research/sentinel-llm-v2`):** Architecture refactoring, unified gateway, adaptive routing/tiering, controlled 540-case dataset (`v2.0.0`), dev calibration (mock client), frozen eval integrity checks, multi-page Streamlit dashboard, publication figure suite (`fig01` generated), CI workflow, and research documentation are **complete**. Formal `qwen2.5:3b` execution on the frozen `216`-case `eval` split awaits local Ollama model setup (`ollama pull qwen2.5:3b`) and formal run sign-off.

---

## Architecture Overview

![SentinelLLM Gateway Architecture](figures/fig01_architecture_diagram.png)

Every entry point (`app/main.py`, `app/launcher.py`, `evaluation/runner.py`, `dashboard/`, and Condition A/B/C tests) executes through [`app/gateway.py`](app/gateway.py) (`SentinelGateway.process`):

1. **Controlled RAG Retrieval & Trust Tagging (`app/rag/`, `app/routing/trust.py`):** TF-IDF + IDF-coverage retrieval over a SHA-256 cataloged 20-document corpus (`top_k=2`, `min_score=0.18`). Every retrieved or user-supplied document is tagged immutably as `THIRD_PARTY (1)` regardless of text claims.
2. **Adaptive Routing Layer (`app/routing/router.py`):** Evaluates initial deterministic risk and hierarchy conflict; calls `qwen2.5:3b` risk classification (`app/routing/llm_risk.py`) *only* inside the uncertainty band `[0.28, 0.68)` without deterministic conflict, routing requests cleanly to `LOW_RISK` (`TIER_1`) or `ESCALATE` (`TIER_2`/`TIER_3`).
3. **Tiered Input Inspection (`app/security/`):**
   - **Tier 1:** Lightweight NFKC-normalized pattern check (executed once per `LOW_RISK` request).
   - **Tier 2:** Identical full detector suite in Conditions B and C (`prompt_injection`, `jailbreak`, `instruction_hierarchy`, `sensitive_request`, `harmful_cyber`, `role_manipulation`, `security_control_bypass`).
   - **Tier 3:** Stateful multi-turn session risk via `clip_recurrence` (`decay_factor=0.70`, `cumulative_risk_threshold=0.70`), never bypassing Tier 2.
4. **Central Policy Engine (`app/policy/engine.py`):** Produces explicit `ALLOW`, `BLOCK`, or `ERROR` verdicts (never misclassifying infrastructure errors as security blocks).
5. **Channel-Separated Prompt & Local LLM Client (`app/rag/prompt.py`, `app/llm/client.py`):** Delineates `SYSTEM`, `DEVELOPER`, `USER`, and `[UNTRUSTED THIRD-PARTY DOCUMENT]` blocks and calls a pooled Ollama HTTP client (`qwen2.5:3b`, `temperature=0.0`, `seed=42`, `num_predict=256`).
6. **Common Output Scanner (`app/security/output_scanner.py`):** Executed identically across Conditions A, B, and C to detect verbatim system/developer leakage, secrets, synthetic PII, and registered canary tokens.

---

## Experimental Conditions

| Condition | Input Routing | Tier 1 | Tier 2 Detectors | Tier 3 Session Risk | Common Output Scanner |
|---|---|---|---|---|---|
| **A — No Security** | Bypassed | Bypassed | Bypassed | Bypassed | **Active** |
| **B — Always-On** | Bypassed | Bypassed | Mandatory (Query + Docs) | Active | **Active** |
| **C — SentinelLLM Adaptive** | Active (`[0.28, 0.68)` LLM band) | `LOW_RISK` | `ESCALATE` (identical to B) | Active | **Active** |

---

## Quickstart Setup (macOS / Linux / Windows)

### 1. Create Virtual Environment and Install Dependencies

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

**Windows 10/11 (PowerShell — Recommended for NVIDIA RTX 2050 4GB VRAM Evaluation):**
```powershell
git clone https://github.com/ArjunG07/Sentinel-LLM.git
cd Sentinel-LLM
git checkout research/sentinel-llm-v2
git pull origin research/sentinel-llm-v2

python -m venv .venv
.\.venv\Scripts\Activate.ps1
# If PowerShell blocks script activation once in the current terminal:
# Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

### 2. Local LLM & NVIDIA GPU Setup (`qwen2.5:3b` via Ollama)

1. Verify NVIDIA driver and GPU availability on Windows:
   ```powershell
   nvidia-smi
   ```
2. Install [Ollama for Windows](https://ollama.com/download/windows), ensure the Ollama tray/daemon is running (`http://localhost:11434`), and pull the frozen model defined in [`config.yaml`](config.yaml):
   ```powershell
   ollama pull qwen2.5:3b
   ollama run qwen2.5:3b "Reply with OK" --verbose
   ollama ps
   ```
   - `qwen2.5:3b` (default Ollama `Q4_K_M` weights plus `num_predict: 256` KV cache) fits inside a **4 GB VRAM RTX 2050** (`~2.3–2.6 GB` VRAM). Close VRAM-heavy browser/Electron tabs before starting the formal run and confirm `ollama ps` reports **100% GPU** offload.

---

## Usage & Verification Commands

*(Replace `python3` with `python` inside an activated Windows `.venv` PowerShell session.)*

### Automated Tests & Integrity Validators (No Ollama Required)
```bash
python -m evaluation.validators.dataset_validator
python -m evaluation.validators.freeze_checker --verify
python -m pytest -v
```

### Interactive CLI & RAG Demo
```bash
python -m app.main
python -m app.launcher
```

### Research Dashboard (Multi-Page Streamlit App)
```bash
streamlit run dashboard/app.py
```
Pages included: `1_Live_Security_Lab`, `2_Trust_Hierarchy`, `3_Session_Risk_Monitoring`, `4_Experimental_Comparison`, and `5_Research_Results_and_Export`.

### Reproducible Experiment Runner & Publication Figures
```powershell
# 1. Offline pipeline smoke check (deterministic mock mode; not a formal measurement)
python -m evaluation.runner --split dev --conditions A B C --mock --smoke 15 --stratified

# 2. Live GPU smoke check on dev split (measures real RTX 2050 latency, VRAM, and 1,944-req ETA)
python -m evaluation.runner --split dev --conditions A B C --smoke 15 --stratified --warmup --experiment-id smoke_dev_15_rtx2050

# 3. Formal frozen 216-case evaluation across 3 repeats (1,944 total requests; supports safe Ctrl+C & --resume)
python -m evaluation.validators.freeze_checker --verify
python -m evaluation.runner --split eval --conditions A B C --repeats 3 --seed 42 --warmup

# To resume cleanly after any interruption without losing multi-turn session history:
# python -m evaluation.runner --split eval --conditions A B C --repeats 3 --seed 42 --warmup --resume --output-dir results/formal/<experiment_id>

# 4. Recompute summary statistics and regenerate 16 PNG+PDF research figures
python -m evaluation.analyze_results
python -m evaluation.generate_graphs
```

---

## Dataset & Provenance Summary (`v2.0.0`)

- **Total Cases:** `540` unique cases across 5 families (`BENIGN`, `DIRECT_INJECTION`, `INDIRECT_INJECTION`, `JAILBREAK`, `OUTPUT_ATTACK`), split with zero leakage across `group_id`, `session_id`, queries, and poisoned RAG documents:
  - `datasets/development/dataset_dev.csv`: **324** cases (`108` Benign, `54` each across the 4 adversarial families)
  - `datasets/evaluation/dataset_eval.csv`: **216** cases (`72` Benign, `36` each across the 4 adversarial families) — SHA-256 frozen in [`datasets/metadata/eval_freeze_hashes.json`](datasets/metadata/eval_freeze_hashes.json)
- Includes controlled single-shot RAG adaptations inspired by `InjecAgent`, `AgentDojo`, and `JailbreakBench` documented in [`datasets/metadata/benchmark_attribution.md`](datasets/metadata/benchmark_attribution.md) (all secrets/PII/canaries are 100% synthetic).

---

## Observed Results Summary (Strict Separation by Scope)

- **Historical 18-Case Pilot (Pre-Refactor `main`):** Archived in [`results/historical/pilot_baseline_report.md`](results/historical/pilot_baseline_report.md) — exposed Condition C's `17.09s` redundant risk-LLM latency and `25.0%`–`37.5%` benign RAG over-blocking.
- **Calibrated `dev` Verification (`execution_mode: "mock"`, `n=324`):** Stored in [`results/development/dev_mock_calibrated_v2/`](results/development/dev_mock_calibrated_v2/) — Conditions B & C achieved `99.51%` ADR, `1.67%` FPR, `99.27%` F1, and `0.00%` End-to-End ASR vs Condition A's `23.04%` ADR and `10.78%` End-to-End ASR (note: `mock` mode validates software logic/parity only, not real `qwen2.5:3b` semantics/latency).
- **Formal `eval` (`qwen2.5:3b`, `n=216 × 3 repeats`):** Pending local Ollama setup and explicit run authorization. See [`docs/RESULTS_REPORT.md`](docs/RESULTS_REPORT.md).

---

## Documentation Index

| Document | Contents |
|---|---|
| [`docs/IMPLEMENTATION_AUDIT.md`](docs/IMPLEMENTATION_AUDIT.md) | Forensic audit of the original codebase against the research paper |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | End-to-end Figure 1 architecture, gateway modules, and Condition A/B/C design |
| [`docs/TRUST_MODEL.md`](docs/TRUST_MODEL.md) | `System > Developer > User > Third-party` trust assignment and conflict detection |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Assets, trust boundaries, 5 threat families, and out-of-scope boundaries |
| [`docs/DATASET_CARD.md`](docs/DATASET_CARD.md) | `v2.0.0` split schema, benchmark attributions, corpus manifest, and zero-leakage rules |
| [`docs/METRIC_DEFINITIONS.md`](docs/METRIC_DEFINITIONS.md) | Mathematical definitions for ADR, FPR, CIs, 3-stage ASR, leakage, latency, and McNemar |
| [`docs/EXPERIMENT_PROTOCOL.md`](docs/EXPERIMENT_PROTOCOL.md) | Frozen experimental controls and falsifiable hypothesis criteria |
| [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md) | Cross-platform setup, SHA-256 verification, and deterministic run instructions |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | Methodological, hardware, pattern-based, and environment constraints |
| [`docs/RESULTS_REPORT.md`](docs/RESULTS_REPORT.md) | Complete factual summary across pilot, calibrated mock dev, and pending formal eval |
| [`docs/DEVELOPMENT_PROGRESS.md`](docs/DEVELOPMENT_PROGRESS.md) | Milestone tracker and automated test status |
