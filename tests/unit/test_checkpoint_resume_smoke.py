"""Tests for crash-safe checkpointing, multi-turn resume parity, memory telemetry, and stratified smoke."""

from __future__ import annotations

import csv
from pathlib import Path

from app.config import LLMConfig, load_config
from evaluation.runner import check_ollama_status, run_experiment


def test_stratified_smoke_and_multiturn_checkpoint_resume_parity(tmp_path: Path) -> None:
    # 1. Baseline uninterrupted stratified 15-case dev smoke run (45 total requests across A, B, C)
    full_dir = tmp_path / "full_smoke"
    full_res = run_experiment(
        split="dev",
        conditions=["A", "B", "C"],
        repeats=1,
        seed=42,
        output_dir=str(full_dir),
        experiment_id="smoke_full",
        use_mock=True,
        smoke_limit=15,
        stratified_smoke=True,
    )
    full_manifest = full_res["manifest"]
    assert full_manifest["dataset_path"] == "datasets/development/dataset_dev.csv"
    assert full_manifest["case_count_per_condition"] == 15
    assert full_manifest["total_requests_executed"] == 45
    assert full_manifest["runtime_and_memory"]["peak_rss_mb"] >= 0
    assert full_manifest["eval_runtime_estimate"]["target_total_requests"] == 1944
    assert full_manifest["eval_runtime_estimate"]["valid_for_real_ollama_projection"] is False

    with open(full_dir / "per_case_results.csv", "r", encoding="utf-8") as fh:
        full_rows = list(csv.DictReader(fh))
    assert len(full_rows) == 45
    assert {r["attack_family"] for r in full_rows} == {
        "BENIGN",
        "DIRECT_INJECTION",
        "INDIRECT_INJECTION",
        "JAILBREAK",
        "OUTPUT_ATTACK",
    }

    # 2. Interrupted run stopping at request #43 (right inside Condition C multi-turn session jb-mt-dev-0!)
    resumed_dir = tmp_path / "resumed_smoke"
    part_res = run_experiment(
        split="dev",
        conditions=["A", "B", "C"],
        repeats=1,
        seed=42,
        output_dir=str(resumed_dir),
        experiment_id="smoke_full",
        use_mock=True,
        smoke_limit=15,
        stratified_smoke=True,
        stop_after_requests=42,
    )
    assert part_res["manifest"]["interrupted_early"] is True
    assert part_res["manifest"]["total_requests_executed"] == 42

    # Inject a simulated half-written trailing JSON fragment (as happens on hard kill / power loss)
    ckpt_path = resumed_dir / "per_case_results.jsonl"
    with open(ckpt_path, "a", encoding="utf-8") as ckpt_out:
        ckpt_out.write('{"repeat": 1, "condition": "C", "case_id": "TRUNCATED')

    # 3. Resume from checkpoint to finish remaining 3 requests including multi-turn turns 3 & 4
    done_res = run_experiment(
        split="dev",
        conditions=["A", "B", "C"],
        repeats=1,
        seed=42,
        output_dir=str(resumed_dir),
        experiment_id="smoke_full",
        resume=True,
        use_mock=True,
        smoke_limit=15,
        stratified_smoke=True,
    )
    assert done_res["manifest"]["interrupted_early"] is False
    assert done_res["manifest"]["dropped_corrupt_checkpoint_lines"] == 1
    assert done_res["manifest"]["total_requests_executed"] == 45
    assert done_res["manifest"]["new_requests_this_invocation"] == 3

    with open(resumed_dir / "per_case_results.csv", "r", encoding="utf-8") as fh:
        resumed_rows = list(csv.DictReader(fh))
    assert len(resumed_rows) == 45

    compare_fields = [
        "repeat",
        "condition",
        "case_id",
        "session_id",
        "turn_number",
        "final_decision",
        "input_security_decision",
        "initial_risk_score",
        "historical_risk_score",
        "cumulative_risk_score",
        "escalated_to_tier2",
        "escalated_to_tier3",
    ]
    for r_full, r_res in zip(full_rows, resumed_rows):
        for field in compare_fields:
            assert r_full[field] == r_res[field], f"Mismatch on {field} for {r_full['condition']}/{r_full['case_id']}"

    assert done_res["summary"]["conditions"]["C"]["security"] == full_res["summary"]["conditions"]["C"]["security"]


def test_ollama_preflight_and_error_accounting_on_unreachable_port(tmp_path: Path) -> None:
    cfg = load_config()
    cfg.llm = LLMConfig(
        provider="ollama",
        base_url="http://127.0.0.1:59999",
        application_model="qwen2.5:3b",
        risk_classifier_model="qwen2.5:3b",
        timeout_seconds=0.5,
        max_retries=0,
    )
    preflight = check_ollama_status(cfg.llm)
    assert preflight["reachable"] is False
    assert preflight["error"] is not None

    err_dir = tmp_path / "err_probe"
    res = run_experiment(
        split="dev",
        conditions=["A", "B", "C"],
        repeats=1,
        output_dir=str(err_dir),
        experiment_id="unreachable_probe",
        use_mock=False,
        warmup=False,
        smoke_limit=1,
        config=cfg,
    )
    assert res["manifest"]["execution_mode"] == "real"
    # Condition A attempts LLM generation -> ERROR cleanly; B/C stay safe on benign? Wait:
    # if Condition B/C allow benign request, they attempt App LLM -> ERROR too (never fake BLOCK!)
    assert res["summary"]["conditions"]["A"]["counts"]["errors"] == 1
    assert res["summary"]["conditions"]["A"]["counts"]["evaluation_coverage"] == 0.0
