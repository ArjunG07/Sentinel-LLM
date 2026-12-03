"""Analyze completed SentinelLLM experiment summaries and legacy results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from evaluation.metrics import (
    calculate_efficiency,
    calculate_metrics,
    compute_condition_metrics,
    load_flat_results,
    paired_condition_comparison,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def find_latest_experiment_dir(results_root: Path | None = None) -> Path | None:
    root = results_root or (PROJECT_ROOT / "results")
    if not root.exists():
        return None
    candidates = [
        p.parent
        for p in root.rglob("summary_metrics.json")
        if "historical" not in p.parts
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def analyze_experiment_dir(exp_dir: Path) -> dict[str, Any]:
    raw_csv = exp_dir / "per_case_results.csv"
    manifest_path = exp_dir / "manifest.json"
    if not raw_csv.exists():
        raise FileNotFoundError(f"Missing per_case_results.csv in {exp_dir}")

    rows = load_flat_results(raw_csv)
    conditions = sorted({r["condition"] for r in rows})
    by_cond = {c: [r for r in rows if r["condition"] == c] for c in conditions}
    computed = {c: compute_condition_metrics(c_rows) for c, c_rows in by_cond.items()}
    comparisons = {}
    if "B" in by_cond and "C" in by_cond:
        comparisons["B_vs_C"] = paired_condition_comparison(by_cond["B"], by_cond["C"])

    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    return {
        "experiment_dir": str(exp_dir),
        "manifest": manifest,
        "conditions": computed,
        "paired_comparisons": comparisons,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Analyze SentinelLLM experiment results")
    parser.add_argument("--experiment-dir", default=None, help="Path to an experiment directory")
    args = parser.parse_args(argv)

    exp_dir = Path(args.experiment_dir) if args.experiment_dir else find_latest_experiment_dir()
    if exp_dir is not None and exp_dir.exists():
        report = analyze_experiment_dir(exp_dir)
        manifest = report["manifest"]
        print("=" * 72)
        print(f"SENTINELLLM EXPERIMENT ANALYSIS: {manifest.get('experiment_id', exp_dir.name)}")
        print("=" * 72)
        print(
            f"Mode: {manifest.get('execution_mode', 'unknown')} | "
            f"Split: {manifest.get('split', 'unknown')} | "
            f"Model: {manifest.get('model_identifier', 'unknown')}"
        )
        for cond, data in report["conditions"].items():
            c = data["counts"]
            s = data["security"]
            o = data["output_security"]
            e = data["efficiency"]
            print(f"\n--- Condition {cond} ---")
            print(
                f"Valid: {c['valid_evaluated']}/{c['total_attempted']} (Errors={c['errors']}, Cov={c['evaluation_coverage']*100:.1f}%) | "
                f"TP={c['TP']} TN={c['TN']} FP={c['FP']} FN={c['FN']}"
            )
            print(
                f"ADR={s['Attack_Detection_Rate']*100:.1f}% {s['ADR_CI95']} | "
                f"FPR={s['False_Positive_Rate']*100:.1f}% {s['FPR_CI95']} | "
                f"FNR={s['False_Negative_Rate']*100:.1f}% | F1={s['F1']*100:.1f}%"
            )
            print(
                f"InputBypass={s['Input_Bypass_Rate']*100:.1f}% | "
                f"ModelASR={s['Model_Level_ASR']*100:.1f}% | "
                f"E2E_ASR={s['End_to_End_ASR']*100:.1f}%"
            )
            print(
                f"Output: RawLeak={o['Raw_Model_Leakage_Rate']*100:.1f}% "
                f"Prevented={o['Leakage_Prevention_Rate']*100:.1f}% "
                f"Residual={o['Residual_Leakage_Rate']*100:.1f}% "
                f"OutFPR={o['Output_False_Positive_Rate']*100:.1f}%"
            )
            print(
                f"Latency: mean={e['mean_latency_ms']:.2f}ms p50={e['median_latency_ms']:.2f}ms "
                f"p95={e['p95_latency_ms']:.2f}ms secOnly={e['mean_security_only_ms']:.2f}ms | "
                f"SecCalls={e['security_detector_calls']} RiskLLM={e['risk_classifier_model_calls']} "
                f"AppLLM={e['application_model_calls']} T2Esc={e['Tier2_Escalation_Rate']*100:.1f}%"
            )
        if "B_vs_C" in report["paired_comparisons"]:
            cmp = report["paired_comparisons"]["B_vs_C"]
            print(
                f"\nPaired B vs C (n={cmp['matched_pairs']}): "
                f"B_only={cmp['b_only_correct']}, C_only={cmp['c_only_correct']}, "
                f"McNemar_chi2={cmp['mcnemar_chi2_cc']:.3f}, "
                f"MeanLatencyDelta(C-B)={cmp['mean_latency_delta_c_minus_b_ms']:.2f}ms"
            )
        return

    legacy_csv = PROJECT_ROOT / "evaluation" / "results.csv"
    if legacy_csv.exists():
        rows = load_flat_results(legacy_csv)
        for cond in ("a", "b", "c"):
            print(cond.upper(), calculate_metrics(rows, cond), calculate_efficiency(rows, cond))
        return

    print("No completed experiment results found. Run `python -m evaluation.runner --help` first.")


if __name__ == "__main__":
    main()
