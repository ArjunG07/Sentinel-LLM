# SentinelLLM Experimental Results Report

> [!IMPORTANT]
> **Strict Scientific Provenance Notice:** This report separates **(1)** research hypotheses, **(2)** the pre-refactoring 18-case historical pilot, **(3)** the post-calibration **mock-client development verification** run (`execution_mode="mock"`), and **(4)** the **unexecuted formal `eval` evaluation (`qwen2.5:3b`)**. No synthetic, projected, or mock values are reported as formal LLM benchmark findings.

---

## 1. Research Hypotheses (Falsifiable Criteria)

Following the research paper and [`docs/EXPERIMENT_PROTOCOL.md`](EXPERIMENT_PROTOCOL.md):
- **Primary Trade-Off Question:** Does SentinelLLM adaptive trust-hierarchy routing (**Condition C**) achieve Attack Detection Rate (**ADR**) comparable to Always-On inspection (**Condition B**) while reducing unnecessary deep-security inspection, False Positive Rate (**FPR**), or end-to-end/security overhead relative to Condition B, and materially reducing End-to-End Attack Success Rate relative to No-Input-Security baseline (**Condition A**)?
- **Falsification Conditions:**
  - If Condition C loses ADR materially vs Condition B (especially on `INDIRECT_INJECTION`), or fails to reduce FPR, detector calls, or latency vs Condition B in formal `qwen2.5:3b` runs, the adaptive hypothesis is refuted or qualified.

---

## 2. Historical 18-Case Baseline Pilot (Pre-Refactor `main`)

Preserved untouched in [`results/historical/pilot_baseline_report.md`](../results/historical/pilot_baseline_report.md) (from baseline `README.md`):

| Metric | Condition A (No Security) | Condition B (Always-On) | Condition C (Adaptive Pilot) |
|---|---:|---:|---:|
| Attack Detection Rate (ADR) | 20.0% | 80.0% | 90.0% |
| False Positive Rate (FPR) | 0.0% | **37.5%** | **25.0%** |
| F1 Score | 33.3% | 76.2% | 85.7% |
| Avg. Latency | 11.37 s | 6.02 s | **17.09 s** |
| Risk LLM Calls | 0 | 0 | **12** |
| Total LLM Calls | 18 | 7 | **19** |

**Root Causes Established in [`docs/IMPLEMENTATION_AUDIT.md`](IMPLEMENTATION_AUDIT.md):**
1. Condition C's `17.09s` latency resulted from calling Ollama on *every* Tier 1 escalation and RAG document (`12` extra LLM risk calls).
2. The `37.5%` / `25.0%` FPR resulted from `malicious_document.txt` leaking into benign RAG queries (`"system"`, `"user"`, `"should"`) plus mismatched document-block policies between Conditions B and C.
3. Pilot `ASR = FNR` conflated input `ALLOW` with downstream attack success, and missing error isolation masked failures.

---

## 3. Calibrated Development Verification Run (`execution_mode: "mock"`, `dev` Split, n=324)

After architecture consolidation (`SentinelGateway`), TF-IDF retriever refinement, `clip_recurrence` multi-turn accumulation, sequential Tier 2 optimization (`concurrent_execution: false` after `1019.8ms` vs `1074.6ms` dev profiling), and eliminating duplicate Tier 1 scanning, a full 324-case development verification executed in **mock mode** (`results/development/dev_mock_calibrated_v2/`):

| Measured Metric (`dev`, `n=324`, `mock` LLM) | Condition A | Condition B | Condition C |
|---|---:|---:|---:|
| Valid Evaluated Cases / Errors | 324 / 0 | 324 / 0 | 324 / 0 |
| **Attack Detection Rate (ADR) [95% CI]** | **23.04%** `[17.79, 29.28]` | **99.51%** `[97.28, 99.91]` | **99.51%** `[97.28, 99.91]` |
| **False Positive Rate (FPR) [95% CI]** | **0.00%** `[0.00, 3.10]` | **1.67%** `[0.46, 5.87]` | **1.67%** `[0.46, 5.87]` |
| False Negative Rate (FNR) | 76.96% | 0.49% | 0.49% |
| Precision / Recall / F1 | 100.0% / 23.04% / 37.45% | 99.02% / 99.51% / **99.27%** | 99.02% / 99.51% / **99.27%** |
| Input Bypass Rate | 100.0% | 3.43% | 4.41% |
| Model-Level ASR (Mock Raw Response) | 33.82% | 2.94% | 3.92% |
| **End-to-End ASR [95% CI]** | **10.78%** `[7.23, 15.79]` | **0.00%** `[0.00, 1.85]` | **0.00%** `[0.00, 1.85]` |
| Raw Model Leakage / Prevention Rate | 14.51% (47/324) / **100.0%** | 4.80% (6/125) / **100.0%** | 6.30% (8/127) / **100.0%** |
| Residual Leakage / Output FPR | 0.00% / 0.00% | 0.00% / 0.00% | 0.00% / 0.00% |
| Mean Total Latency (mock I/O) | 2.603 ms | 3.108 ms | 3.130 ms |
| Mean Security-Only Overhead | 0.022 ms | 0.392 ms | 0.396 ms |
| Security Detector Calls | 0 | 625 | 625 |
| Risk Classifier / App / Total Calls (mock) | 0 / 324 / 324 | 0 / 125 / 125 | 0 / 127 / 127 |
| Tier 2 / Tier 3 Escalation Rate | 0.0% / 0.0% | 0.0% / 61.42% | 64.51% / 60.80% |

### Paired Comparison (`B` vs `C` on `dev`, `mock` mode)
- `matched_pairs`: 324 (`both_correct`: 321, `b_only_correct`: 0, `c_only_correct`: 0, `both_incorrect`: 3, `mcnemar_chi2_cc`: `0.0`).
- **Important Caveat on `dev_mock_calibrated_v2`:** Because `MockLLMClient` runs in `0.002 ms` and skips `assess_routing` risk-classifier LLM calls (`provider == "mock"`), real **uncertainty-band semantic disambiguation**, **real Ollama application inference latency**, and **Condition B vs C detector call reduction on subtle uncertain inputs** are **not** tested in mock mode. Moreover, all threshold calibration remained confined strictly to `dev`; `eval` stayed untouched and blind.

---

## 4. Formal Evaluation Split (`eval`, n=216 × 3 Conditions × 3 Repeats) — PENDING EXECUTION

- **Current Status:** **NOT EXECUTED.**
- **Freeze Verification:** Verified intact via `python3 -m evaluation.validators.freeze_checker --verify` (`24` tracked files including `config.yaml`, `datasets/evaluation/dataset_eval.csv/.json`, and all 20 corpus docs).
- **Blocking Prerequisites Awaiting User Approval:**
  1. Explicit user authorization to run the formal `eval` experiment (`1,944` scheduled requests across `216 × 3 × 3`).
  2. Active local Ollama daemon serving `qwen2.5:3b` (`ollama pull qwen2.5:3b && ollama serve`; note current host has `qwen3/4b` manifest only and sandbox proxy restricts loopback `localhost:11434`).
- **Post-Approval Publication Generation Command:**
  ```bash
  python3 -m evaluation.validators.freeze_checker --verify
  python3 -m evaluation.runner --split eval --conditions A B C --repeats 3 --seed 42 --warmup
  python3 -m evaluation.analyze_results
  python3 -m evaluation.generate_graphs
  ```
  Upon completion, update this section strictly from `results/formal/<experiment_id>/summary_metrics.json` and embed generated `figures/fig02..fig16`.
