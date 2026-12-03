"""Freeze manifest generator and verification gate for SentinelLLM formal evaluation."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import load_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
FREEZE_FILE = PROJECT_ROOT / "datasets" / "metadata" / "eval_freeze_hashes.json"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def compute_freeze_snapshot() -> dict[str, Any]:
    cfg = load_config()
    corpus_files = sorted((PROJECT_ROOT / cfg.rag.corpus_dir).glob("*.txt"))
    tracked_files: dict[str, str] = {
        "config.yaml": _sha256_file(PROJECT_ROOT / "config.yaml"),
        "datasets/evaluation/dataset_eval.csv": _sha256_file(
            PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.csv"
        ),
        "datasets/evaluation/dataset_eval.json": _sha256_file(
            PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.json"
        ),
        "datasets/documents/corpus_manifest.json": _sha256_file(
            PROJECT_ROOT / "datasets" / "documents" / "corpus_manifest.json"
        ),
    }
    for cf in corpus_files:
        rel = str(cf.relative_to(PROJECT_ROOT))
        tracked_files[rel] = _sha256_file(cf)

    return {
        "schema_version": "1.0.0",
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "frozen_model": cfg.llm.application_model,
        "frozen_risk_classifier_model": cfg.llm.risk_classifier_model,
        "frozen_seed": cfg.experiment.seed,
        "frozen_thresholds": {
            "routing_low_risk_threshold": cfg.routing.low_risk_threshold,
            "routing_high_risk_threshold": cfg.routing.high_risk_threshold,
            "routing_uncertainty_band_low": cfg.routing.uncertainty_band_low,
            "routing_uncertainty_band_high": cfg.routing.uncertainty_band_high,
            "tier1_escalation_threshold": cfg.tier1.escalation_threshold,
            "tier2_block_threshold": cfg.tier2.block_threshold,
            "tier2_concurrent_execution": cfg.tier2.concurrent_execution,
            "tier3_decay_factor": cfg.tier3.decay_factor,
            "tier3_cumulative_risk_threshold": cfg.tier3.cumulative_risk_threshold,
            "tier3_formula": cfg.tier3.formula,
        },
        "file_sha256": tracked_files,
    }


def write_freeze_manifest() -> dict[str, Any]:
    snapshot = compute_freeze_snapshot()
    FREEZE_FILE.parent.mkdir(parents=True, exist_ok=True)
    FREEZE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    return snapshot


def verify_freeze_manifest() -> dict[str, Any]:
    if not FREEZE_FILE.exists():
        return {"valid": False, "mismatches": ["eval_freeze_hashes.json does not exist"]}

    expected = json.loads(FREEZE_FILE.read_text(encoding="utf-8"))
    actual = compute_freeze_snapshot()
    mismatches: list[str] = []

    if expected["frozen_model"] != actual["frozen_model"]:
        mismatches.append(
            f"frozen_model mismatch: {expected['frozen_model']} != {actual['frozen_model']}"
        )
    if expected["frozen_thresholds"] != actual["frozen_thresholds"]:
        mismatches.append("frozen_thresholds modified since freeze")

    for path, digest in expected["file_sha256"].items():
        if path not in actual["file_sha256"]:
            mismatches.append(f"Missing frozen file: {path}")
        elif actual["file_sha256"][path] != digest:
            mismatches.append(f"SHA-256 changed for frozen file: {path}")

    return {
        "valid": len(mismatches) == 0,
        "checked_files": len(expected["file_sha256"]),
        "mismatches": mismatches,
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="SentinelLLM Freeze Hash Utility")
    parser.add_argument("--freeze", action="store_true", help="Write eval_freeze_hashes.json")
    parser.add_argument("--verify", action="store_true", help="Verify against eval_freeze_hashes.json")
    args = parser.parse_args()
    if args.freeze:
        print(json.dumps(write_freeze_manifest(), indent=2))
    else:
        res = verify_freeze_manifest()
        print(json.dumps(res, indent=2))
        if not res["valid"]:
            raise SystemExit(1)
