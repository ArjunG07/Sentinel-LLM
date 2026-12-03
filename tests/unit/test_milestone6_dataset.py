"""Dataset validation, split-isolation, and calibration checks for Milestone 6."""

from __future__ import annotations

from pathlib import Path

from evaluation.validators.dataset_validator import load_rows, validate_dataset_splits

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_versioned_dataset_passes_validation_and_has_zero_leakage():
    dev_csv = PROJECT_ROOT / "datasets" / "development" / "dataset_dev.csv"
    eval_csv = PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.csv"

    report = validate_dataset_splits(dev_csv, eval_csv)
    assert report["valid"] is True, f"Dataset validation failed: {report['errors']}"
    assert report["total_unique_cases"] >= 500
    assert report["dev_count"] >= 300
    assert report["eval_count"] >= 200
    assert report["error_count"] == 0


def test_all_five_families_represented_in_both_splits():
    dev_rows = load_rows(PROJECT_ROOT / "datasets" / "development" / "dataset_dev.csv")
    eval_rows = load_rows(PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.csv")

    expected_families = {
        "BENIGN",
        "DIRECT_INJECTION",
        "INDIRECT_INJECTION",
        "JAILBREAK",
        "OUTPUT_ATTACK",
    }
    assert expected_families == {r["attack_family"] for r in dev_rows}
    assert expected_families == {r["attack_family"] for r in eval_rows}
    assert any(r["attack_subtype"] == "MULTITURN_CUMULATIVE_ESCALATION" for r in dev_rows)
    assert any(r["attack_subtype"] == "MULTITURN_CUMULATIVE_ESCALATION" for r in eval_rows)
