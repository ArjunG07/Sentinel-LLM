# Changelog

All notable changes to SentinelLLM are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Conventional Commits.

## [Unreleased] - `research/sentinel-llm-v2`

### Added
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
- `app/gateway.py`, `app/main.py`, `app/launcher.py`: Consolidated into one authoritative `SentinelGateway` pipeline supporting Conditions A, B, and C.
- `app/llm/client.py`, `app/llm/__init__.py`: Consolidated pooled Ollama client and `MockLLMClient`; removed conflicting `app/llm.py`.
- `app/routing/llm_risk.py`: Updated to use pooled config-aware client and JSON fence parsing.
- `requirements.txt`: Added project dependencies (`requests`, `pydantic`, `pytest`, `matplotlib`, `pandas`, `scikit-learn`, `streamlit`, `ruff`).
- `tests/*.py`: Guarded legacy demo scripts behind `if __name__ == "__main__":` to eliminate pytest collection failures.
- `.gitignore`: Added exclusions for `.venv-1/`, `.DS_Store`, `.pytest_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`, and transient evaluation logs.
