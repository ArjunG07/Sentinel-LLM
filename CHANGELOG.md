# Changelog

All notable changes to SentinelLLM are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Conventional Commits.

## [Unreleased] - `research/sentinel-llm-v2`

### Added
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
