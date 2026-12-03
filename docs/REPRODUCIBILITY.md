# Reproducibility Guide

## 1. Environment & Dependency Setup

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 2. Verification Without External Models (Offline / CI)

All unit, integration, dataset, freeze-integrity, and regression checks run deterministically without Ollama:
```bash
python3 -m pytest -v
python3 -m evaluation.validators.dataset_validator
python3 -m evaluation.validators.freeze_checker --verify
```

To test the end-to-end experiment runner pipeline in offline mock mode (tagged `"execution_mode": "mock"` in `manifest.json`):
```bash
python3 -m evaluation.runner --split dev --conditions A B C --smoke 12 --mock
```

## 3. Formal Local Model Execution (Ollama / NVIDIA GPU on Windows)

1. Install [Ollama](https://ollama.com/) (`http://localhost:11434`). On Windows + NVIDIA RTX 2050 (4 GB VRAM), verify CUDA driver (`nvidia-smi`) and confirm GPU offload after pulling:
   ```powershell
   ollama pull qwen2.5:3b
   ollama run qwen2.5:3b "Reply with OK"
   ollama ps
   ```
2. Verify frozen configuration and dataset hashes before running:
   ```powershell
   python -m evaluation.validators.freeze_checker --verify
   ```
3. Run a 15-case stratified dev smoke check to confirm real GPU latency, VRAM fit (`loaded_models`), and runtime projection:
   ```powershell
   python -m evaluation.runner --split dev --conditions A B C --smoke 15 --stratified --warmup --experiment-id smoke_dev_15_gpu
   ```
4. Execute the frozen 3-repeat formal evaluation (`1,944` requests; interrupt-safe via `--resume`) and generate figures:
   ```powershell
   python -m evaluation.runner --split eval --conditions A B C --repeats 3 --seed 42 --warmup
   python -m evaluation.analyze_results
   python -m evaluation.generate_graphs
   ```

## 4. Recorded Provenance Artifacts

Every run outputs a dedicated directory containing:
- `manifest.json` — Git commit hash, branch, dirty status, dataset SHA-256, config SHA-256, Python/OS/hardware metadata, model identifier, seed, detector versions, error counts, and coverage.
- `per_case_results.csv` & `per_case_results.jsonl` — Full per-request measurements.
- `summary_metrics.json` & `summary_table.csv` — Aggregate metrics, 95% Wilson CIs, per-family breakdown, output leakage metrics, and paired McNemar B vs C statistics.
