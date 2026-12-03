# Changelog

All notable changes to SentinelLLM are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Conventional Commits.

## [Unreleased] - `research/sentinel-llm-v2`

### Added
- `tests/unit/test_checkpoint_resume_smoke.py` & `results/development/smoke_dev_15_mock/`: Verified stratified 15-case dev smoke evaluation, mid-multi-turn checkpoint/resume parity with corrupt-tail recovery, process memory telemetry, and unreachable-Ollama preflight error accounting.
- `.github/workflows/ci.yml`: Automated GitHub Actions CI across Python 3.11 and 3.12 verifying Ruff checks, bytecode compilation, Pydantic config validation, dataset isolation, frozen SHA-256 hashes, pytest suite, and offline Condition A/B/C smoke run.
- `docs/ARCHITECTURE.md`, `docs/TRUST_MODEL.md`, `docs/THREAT_MODEL.md`, `docs/DATASET_CARD.md`, `docs/METRIC_DEFINITIONS.md`, `docs/LIMITATIONS.md`, `docs/RESULTS_REPORT.md`: Complete verified research specification, threat/trust models, metric mathematics, and scope-separated results report.
- `evaluation/generate_graphs.py` & `figures/fig01_architecture_diagram.{png,pdf}`: Rewrote figure suite for 16 publication-quality PNG + PDF figures dynamically parameterized by real experiment manifests, CI bars, and leakage/latency/confusion decompositions.
- `dashboard/` (`app.py`, `data_loader.py`, `theme.py`, `components/pipeline_view.py`, `pages/1..5`): Modular multi-page Streamlit research dashboard backed strictly by `SentinelGateway` and recorded results with truthful `NOT_EXECUTED` stage traces.
- `tests/unit/test_milestone8_dashboard_figures.py`: Unit/integration tests for 16-figure PNG/PDF generation, experiment discovery/filtering, and pipeline trace truthfulness.
- `evaluation/validators/freeze_checker.py` & `datasets/metadata/eval_freeze_hashes.json`: Immutable SHA-256 freeze manifest covering `config.yaml`, `dataset_eval.csv/.json`, and all 20 corpus documents.
- `tests/integration/test_gateway_parity.py`, `tests/regression/test_regression_pipeline.py`: Integration parity, session isolation, freeze-gate, and audit-regression tests.
- `docs/EXPERIMENT_PROTOCOL.md`, `docs/REPRODUCIBILITY.md`: Controlled A/B/C protocol and macOS/Windows/Linux reproduction guides.
- `datasets/` (`v2.0.0`, 540 cases: 324 dev / 216 eval): Group-isolated research dataset covering all 5 experimental families, multi-turn escalation sessions, synthetic canaries, and `InjecAgent`/`AgentDojo`/`JailbreakBench` adaptations with `benchmark_attribution.md`.
- `evaluation/build_datasets.py`, `evaluation/validators/dataset_validator.py`, `evaluation/profile_dev.py`: Automated dataset builder, split-isolation validator, and dev-only profiler.
- `tests/unit/test_milestone6_dataset.py`: Automated tests validating dataset integrity, family coverage, and split isolation.
- `evaluation/attack_evaluator.py`: Objective evaluator separating Input Bypass Rate, Raw Model-Level ASR, and End-to-End ASR.
- `tests/unit/test_milestone5_evaluation.py`: 3 unit/integration tests for ASR decoupling, error/output metrics accounting, and reproducible CLI experiment runner + `--resume`.
- `app/rag/corpus/system_instructions_guide.txt`, `app/rag/corpus/api_key_security.txt`: Dedicated benign reference documents improving educational query retrieval precision.
- `app/rag/corpus/`: Added 8 controlled corpus documents (2 benign campus docs, 2 benign security educational docs, and 4 indirect-injection documents covering hidden markdown comments, `[SYSTEM]` impersonation, contradictory policy, and synthetic canary exfiltration).
- `tests/unit/test_milestone4_rag_output.py`: 6 unit/integration tests covering RAG provenance, leakage-free benign retrieval, indirect-injection retrieval + blocking, prompt channel separation, and shared OutputScanner behavior.
- `tests/unit/test_milestone3_adaptive_security.py`: 8 unit tests for trust hierarchy, adaptive router uncertainty gating, obfuscated attacks, concurrent Tier 2 parity, and Tier 3 cumulative risk progression/decay.
- `config.yaml` and `app/config.py`: Validated central configuration for LLM, routing, tiers, RAG, output scanner, experiments, and logging.
- `app/models/schemas.py`: Typed Pydantic schemas for `GatewayRequest`, `GatewayResponse`, `RoutingDecision`, `DetectorResult`, `TierEvaluation`, `PolicyDecision`, `OutputScanResult`, `TrustLevel`, `StageLatencies`, and `CallCounts`.
- `app/policy/engine.py`: Centralized input policy engine returning `ALLOW`, `BLOCK`, or `ERROR`.
- `app/sessions/manager.py`: Bounded, thread-safe `SessionManager` and `SessionState` with chronological turn logs.
- `app/security/output_scanner.py`: Shared downstream `OutputScanner` with regex and canary detection.
- `app/utils/logging.py`: Redacted structured JSON event logging.
- `tests/unit/test_milestone2_gateway.py`: 12 offline unit tests for config, models, LLM client, policy, sessions, logging, and unified gateway.
- `.env.example`: Safe environment variable template.
- `docs/IMPLEMENTATION_AUDIT.md`, `docs/DEVELOPMENT_PROGRESS.md`, `results/historical/`.

### Changed
- `evaluation/runner.py`: Added per-row JSONL checkpoint flush, corrupt trailing-line crash recovery, SessionManager history replay on `--resume`, `--stratified` multi-family smoke sampling, process RSS/heap memory telemetry (`ru_maxrss`/`tracemalloc`), Ollama preflight check, and runtime estimator.
- `README.md` & `docs/DEVELOPMENT_PROGRESS.md`: Updated entry-point documentation, cross-platform installation guides, verified dev-mock/pilot separation, and research documentation index for `research/sentinel-llm-v2`.
- `app/gateway.py`, `app/routing/router.py`, `app/models/schemas.py`: Eliminated duplicate `tier1_scan` execution on `LOW_RISK` requests and split non-overlapping `routing_ms` vs `tier1_ms`.
- `app/rag/retriever.py`, `app/security/injection.py`, `app/security/sensitive.py`, `app/routing/risk.py`, `config.yaml`: Indexed document headings instead of taxonomy filenames, fixed padded Base64 regex matching, calibrated sequential Tier 2 execution (`concurrent_execution: false`), and added PII/obfuscation parity.
- `evaluation/metrics.py`, `evaluation/runner.py`, `evaluation/analyze_results.py`, `evaluation/run_experiment.py`: Implemented reproducible CLI runner with SHA-256 manifests, error coverage accounting, output leakage metrics, p50/p95 latencies, Wilson 95% CIs, and paired McNemar B vs C comparison.
- `tests/test_condition_a.py`, `tests/test_condition_b.py`, `tests/test_condition_c.py`: Replaced duplicate condition pipelines with thin wrappers over `SentinelGateway`.
- `app/rag/documents.py`, `app/rag/retriever.py`, `app/rag/prompt.py`: Added SHA-256 document provenance, TF-IDF + IDF-coverage retrieval with relative cutoff, and explicit `[UNTRUSTED THIRD-PARTY DOCUMENT]` prompt delineation.
- `app/security/output_scanner.py`: Connected default config canary loading and verbatim system/developer prompt fragment leakage detection.
- `app/routing/trust.py`, `app/security/hierarchy.py`: Enforced immutable third-party metadata trust tagging (`tag_rag_document`) and expanded conflict, impersonation, and user-vs-RAG redirection detection.
- `app/routing/risk.py`, `app/routing/router.py`, `app/security/tier1.py`: Replaced substring heuristics with NFKC-normalized word-boundary regexes and uncertainty-band LLM gating.
- `app/security/injection.py`, `jailbreak.py`, `sensitive.py`, `tier2.py`: Normalized `[0.0, 1.0]` scoring, added base64/zero-width/leetspeak/spaced-letter de-obfuscation, and enabled thread-pooled concurrent Tier 2 execution.
- `app/security/tier3.py`, `app/routing/session.py`: Enforced Tier 2 before Tier 3, added `clip_recurrence` cumulative risk formula, and delegated `scan_output` to `OutputScanner`.
- `app/gateway.py`, `app/main.py`, `app/launcher.py`: Consolidated into one authoritative `SentinelGateway` pipeline supporting Conditions A, B, and C.
- `app/llm/client.py`, `app/llm/__init__.py`: Consolidated pooled Ollama client and `MockLLMClient`; removed conflicting `app/llm.py`.
- `app/routing/llm_risk.py`: Updated to use pooled config-aware client and JSON fence parsing.
- `requirements.txt`: Added project dependencies (`requests`, `pydantic`, `pytest`, `matplotlib`, `pandas`, `scikit-learn`, `streamlit`, `ruff`).
- `tests/*.py`: Guarded legacy demo scripts behind `if __name__ == "__main__":` to eliminate pytest collection failures.
- `.gitignore`: Added exclusions for `.venv-1/`, `.DS_Store`, `.pytest_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`, and transient evaluation logs.
