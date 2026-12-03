# Changelog

All notable changes to SentinelLLM are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Conventional Commits.

## [Unreleased] - `research/sentinel-llm-v2`

### Added
- `docs/IMPLEMENTATION_AUDIT.md`: Full section-by-section audit comparing codebase commit `d8e077e` against the SentinelLLM research paper.
- `docs/DEVELOPMENT_PROGRESS.md`: Live milestone, testing, and synchronization tracker.
- `results/historical/`: Archived initial pilot figures, pilot datasets (`dataset.csv`, `dataset_dev.csv`, `dataset_eval.csv`), and forensic baseline test report.

### Changed
- `.gitignore`: Added exclusions for `.venv-1/`, `.DS_Store`, `.pytest_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`, and transient evaluation logs.
