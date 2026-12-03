"""Pure-Python data loader and filter engine backed strictly by real recorded experiments."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evaluation.metrics import compute_condition_metrics, load_flat_results, paired_condition_comparison

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class ExperimentRecord:
    """Metadata handle for one recorded experiment directory."""

    experiment_id: str
    scope: str  # "formal" | "development"
    execution_mode: str
    split: str
    dataset_version: str
    model_identifier: str
    timestamp_utc: str
    path: Path
    manifest: dict[str, Any]
    summary: dict[str, Any]


def discover_experiments(results_root: Path | None = None) -> list[ExperimentRecord]:
    """Discover real recorded experiments (excluding historical pilot archives)."""
    root = results_root or (PROJECT_ROOT / "results")
    if not root.exists():
        return []

    records: list[ExperimentRecord] = []
    for manifest_path in sorted(root.rglob("manifest.json")):
        if "historical" in manifest_path.parts:
            continue
        exp_dir = manifest_path.parent
        summary_path = exp_dir / "summary_metrics.json"
        raw_csv = exp_dir / "per_case_results.csv"
        if not summary_path.exists() or not raw_csv.exists():
            continue

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        scope = "formal" if "formal" in exp_dir.parts else "development"
        records.append(
            ExperimentRecord(
                experiment_id=str(manifest.get("experiment_id", exp_dir.name)),
                scope=scope,
                execution_mode=str(manifest.get("execution_mode", "unknown")),
                split=str(manifest.get("split", "unknown")),
                dataset_version=str(manifest.get("dataset_version", "unknown")),
                model_identifier=str(manifest.get("model_identifier", "unknown")),
                timestamp_utc=str(manifest.get("timestamp_utc", "")),
                path=exp_dir,
                manifest=manifest,
                summary=summary,
            )
        )

    # Prefer formal real experiments first, then newest timestamp
    records.sort(
        key=lambda r: (
            1 if r.scope == "formal" and r.execution_mode == "real" else 0,
            r.timestamp_utc,
        ),
        reverse=True,
    )
    return records


def load_filtered_comparison(
    exp: ExperimentRecord,
    *,
    conditions: list[str] | None = None,
    attack_families: list[str] | None = None,
    attack_subtypes: list[str] | None = None,
) -> dict[str, Any]:
    """Load per-case rows from `exp` and recompute metrics under selected filters."""
    rows = load_flat_results(exp.path / "per_case_results.csv")
    filtered = [
        r
        for r in rows
        if (not conditions or r["condition"] in conditions)
        and (not attack_families or r["attack_family"] in attack_families)
        and (not attack_subtypes or r["attack_subtype"] in attack_subtypes)
    ]

    present_conds = sorted({r["condition"] for r in filtered})
    by_cond = {c: [r for r in filtered if r["condition"] == c] for c in present_conds}
    computed = {c: compute_condition_metrics(c_rows) for c, c_rows in by_cond.items()}
    comparisons: dict[str, Any] = {}
    if "B" in by_cond and "C" in by_cond:
        comparisons["B_vs_C"] = paired_condition_comparison(by_cond["B"], by_cond["C"])

    return {
        "filtered_rows": filtered,
        "conditions": computed,
        "paired_comparisons": comparisons,
    }


def list_generated_figures(figures_dir: Path | None = None) -> list[Path]:
    fdir = figures_dir or (PROJECT_ROOT / "figures")
    if not fdir.exists():
        return []
    return sorted(fdir.glob("*.png"))
