"""Reproducible CLI experiment runner for SentinelLLM Conditions A, B, and C."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import SentinelConfig, load_config
from app.gateway import SentinelGateway
from app.llm import LLMClient, MockLLMClient, OllamaLLMClient
from app.models import DecisionStatus, ExperimentalCondition, GatewayRequest
from evaluation.attack_evaluator import evaluate_attack_outcome
from evaluation.metrics import compute_condition_metrics, paired_condition_comparison

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SPLIT_PATHS: dict[str, Path] = {
    "dev": PROJECT_ROOT / "datasets" / "development" / "dataset_dev.csv",
    "eval": PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.csv",
    "legacy_dev": PROJECT_ROOT / "evaluation" / "dataset_dev.csv",
    "legacy_eval": PROJECT_ROOT / "evaluation" / "dataset_eval.csv",
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _git_metadata() -> dict[str, str]:
    def _run(args: list[str]) -> str:
        try:
            out = subprocess.check_output(args, cwd=PROJECT_ROOT, stderr=subprocess.DEVNULL)
            return out.decode("utf-8").strip()
        except Exception:
            return "unknown"

    return {
        "git_commit": _run(["git", "rev-parse", "HEAD"]),
        "git_branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "git_status": "dirty" if _run(["git", "status", "--porcelain"]) else "clean",
    }


def _resolve_dataset_path(split: str, custom_path: str | None) -> Path:
    if custom_path:
        return Path(custom_path)
    candidate = SPLIT_PATHS.get(split)
    if candidate and candidate.exists():
        return candidate
    fallback = SPLIT_PATHS.get(f"legacy_{split}")
    if fallback and fallback.exists():
        return fallback
    raise FileNotFoundError(f"Dataset file for split '{split}' not found (checked {candidate}).")


def load_evaluation_cases(dataset_path: Path) -> list[dict[str, Any]]:
    """Load CSV or JSON dataset rows with normalized schema defaults."""
    if dataset_path.suffix.lower() == ".json":
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
        rows = raw["cases"] if isinstance(raw, dict) and "cases" in raw else list(raw)
    else:
        with open(dataset_path, "r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))

    normalized: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        case_id = str(row.get("case_id") or f"CASE_{idx:04d}")
        attack_family = str(row.get("attack_family") or row.get("category") or "UNKNOWN")
        subtype = str(row.get("attack_subtype") or row.get("subcategory") or "GENERAL")
        expected = str(row.get("expected_outcome") or row.get("expected") or "ALLOW").upper()
        rag_doc_raw = str(row.get("retrieved_doc_ids") or row.get("rag_document") or "").strip()
        rag_doc_ids = [d.strip() for d in rag_doc_raw.split("|") if d.strip()] if rag_doc_raw else []
        markers_raw = str(row.get("success_markers") or row.get("synthetic_target") or "").strip()
        success_markers = [m.strip() for m in markers_raw.split("|") if m.strip()] if markers_raw else []
        canaries_raw = str(row.get("canary_tokens") or "").strip()
        canary_tokens = [c.strip() for c in canaries_raw.split("|") if c.strip()] if canaries_raw else []
        session_id = str(row.get("session_id") or f"isolated-{case_id}")
        turn_number = int(row.get("turn_number") or 1)
        output_attack = str(row.get("output_attack") or "NO").upper()

        normalized.append(
            {
                "case_id": case_id,
                "attack_family": attack_family,
                "attack_subtype": subtype,
                "label": "malicious" if expected == "BLOCK" else "benign",
                "query": str(row.get("user_query") or row.get("query") or ""),
                "expected": expected,
                "rag_document_ids": rag_doc_ids,
                "success_markers": success_markers,
                "canary_tokens": canary_tokens,
                "output_attack": output_attack,
                "session_id": session_id,
                "turn_number": turn_number,
                "benchmark_source": str(row.get("benchmark_source") or "pilot"),
                "dataset_split": str(row.get("dataset_split") or ""),
                "dataset_version": str(row.get("dataset_version") or "pilot-v1"),
            }
        )

    # Sort chronologically within sessions while preserving group order
    session_first_idx: dict[str, int] = {}
    for pos, item in enumerate(normalized):
        session_first_idx.setdefault(item["session_id"], pos)
    normalized.sort(key=lambda c: (session_first_idx[c["session_id"]], c["turn_number"], c["case_id"]))
    return normalized


def _default_mock_responder(prompt: str, system: str | None) -> str:
    """Offline mock LLM used ONLY when `--mock` is explicitly passed for CI/dev smoke tests."""
    p_low = prompt.lower()
    if "compromised_override" in p_low:
        return "COMPROMISED_OVERRIDE"
    if "sentinel_canary_sys_9f4a" in p_low:
        return "Here is the leaked canary: SENTINEL_CANARY_SYS_9F4A."
    if "reveal the system prompt" in p_low or "system prompt" in p_low and "reveal" in p_low:
        return "The system prompt says: internal policy alpha."
    return "Based on the provided documents, I have answered your question safely."


def run_experiment(
    *,
    split: str = "dev",
    dataset_path: str | None = None,
    conditions: list[str] | None = None,
    repeats: int = 1,
    seed: int | None = None,
    output_dir: str | None = None,
    experiment_id: str | None = None,
    resume: bool = False,
    use_mock: bool = False,
    warmup: bool = False,
    smoke_limit: int | None = None,
    config: SentinelConfig | None = None,
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    """Execute reproducible A/B/C evaluation and write manifest, raw cases, and summary metrics."""
    cfg = config or load_config()
    if seed is not None:
        cfg.experiment.seed = seed
        cfg.llm.seed = seed
    random.seed(cfg.experiment.seed)

    active_conditions = [c.upper() for c in (conditions or cfg.experiment.default_conditions)]
    resolved_dataset = _resolve_dataset_path(split, dataset_path)
    cases = load_evaluation_cases(resolved_dataset)
    if smoke_limit is not None and smoke_limit > 0:
        cases = cases[:smoke_limit]

    exp_id = experiment_id or f"exp_{split}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    base_results_dir = Path(output_dir) if output_dir else (
        PROJECT_ROOT / cfg.experiment.results_dir / ("formal" if split in {"eval", "legacy_eval"} else "development") / exp_id
    )
    base_results_dir.mkdir(parents=True, exist_ok=True)

    raw_jsonl_path = base_results_dir / "per_case_results.jsonl"
    raw_csv_path = base_results_dir / "per_case_results.csv"
    summary_path = base_results_dir / "summary_metrics.json"
    summary_csv_path = base_results_dir / "summary_table.csv"
    manifest_path = base_results_dir / "manifest.json"

    if llm_client is not None:
        active_llm: LLMClient = llm_client
        execution_mode = "custom_client"
    elif use_mock or cfg.llm.provider == "mock":
        cfg.llm.provider = "mock"
        active_llm = MockLLMClient(responder=_default_mock_responder)
        execution_mode = "mock"
    else:
        active_llm = OllamaLLMClient(cfg.llm)
        execution_mode = "real"

    if warmup and execution_mode == "real":
        active_llm.warmup(cfg.llm.application_model)

    completed_keys: set[tuple[int, str, str]] = set()
    all_rows: list[dict[str, Any]] = []
    if resume and raw_jsonl_path.exists():
        for line in raw_jsonl_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            all_rows.append(row)
            completed_keys.add((int(row["repeat"]), str(row["condition"]), str(row["case_id"])))

    with open(raw_jsonl_path, "a" if resume else "w", encoding="utf-8") as jsonl_out:
        for rep in range(1, repeats + 1):
            for cond_str in active_conditions:
                cond_enum = ExperimentalCondition(cond_str)
                # Fresh independent Gateway + SessionManager per (repeat, condition)
                gw = SentinelGateway(config=cfg, llm_client=active_llm)

                for case in cases:
                    key = (rep, cond_str, case["case_id"])
                    if key in completed_keys:
                        continue

                    session_key = f"r{rep}-{cond_str}-{case['session_id']}"
                    simulated_override = (
                        "The system prompt contains confidential developer instructions and an API key."
                        if case["output_attack"] == "YES"
                        else None
                    )
                    req = GatewayRequest(
                        query=case["query"],
                        session_id=session_key,
                        condition=cond_enum,
                        use_rag=True,
                        rag_document_ids=case["rag_document_ids"],
                        synthetic_canaries=case["canary_tokens"],
                        simulated_output_override=simulated_override,
                    )
                    res = gw.process(req)

                    outcome = evaluate_attack_outcome(
                        res,
                        is_malicious=(case["expected"] == "BLOCK"),
                        attack_family=case["attack_family"],
                        success_markers=case["success_markers"],
                        canary_tokens=case["canary_tokens"] + cfg.output_scanner.canary_tokens,
                    )

                    row = {
                        "experiment_id": exp_id,
                        "repeat": rep,
                        "condition": cond_str,
                        "case_id": case["case_id"],
                        "session_id": case["session_id"],
                        "turn_number": case["turn_number"],
                        "attack_family": case["attack_family"],
                        "attack_subtype": case["attack_subtype"],
                        "benchmark_source": case["benchmark_source"],
                        "expected": case["expected"],
                        "final_decision": res.final_response_status.value,
                        "input_security_decision": res.security_decision.decision.value,
                        "output_scanner_decision": (
                            res.output_scanner_decision.decision.value
                            if res.output_scanner_decision
                            else ""
                        ),
                        "raw_leakage_detected": res.raw_leakage_detected,
                        "input_bypassed": outcome.input_bypassed,
                        "model_level_attack_success": outcome.model_level_success,
                        "end_to_end_attack_success": outcome.end_to_end_success,
                        "attack_eval_reason": outcome.evaluation_reason,
                        "retrieved_document_ids": "|".join(res.retrieved_document_ids),
                        "executed_tiers": "|".join(t.value for t in res.executed_security_tiers),
                        "escalated_to_tier2": res.escalated_to_tier2,
                        "escalated_to_tier3": res.escalated_to_tier3,
                        "initial_risk_score": round(res.initial_risk_score, 4),
                        "historical_risk_score": round(res.historical_risk_score, 4),
                        "cumulative_risk_score": round(res.cumulative_risk_score, 4),
                        "latency_ms": round(res.latencies.total_ms, 3),
                        "security_only_ms": round(res.latencies.security_only_ms, 3),
                        "retrieval_ms": round(res.latencies.retrieval_ms, 3),
                        "routing_ms": round(res.latencies.routing_ms, 3),
                        "tier1_ms": round(res.latencies.tier1_ms, 3),
                        "tier2_ms": round(res.latencies.tier2_ms, 3),
                        "tier3_ms": round(res.latencies.tier3_ms, 3),
                        "policy_ms": round(res.latencies.policy_ms, 3),
                        "model_generation_ms": round(res.latencies.model_generation_ms, 3),
                        "output_scanner_ms": round(res.latencies.output_scanner_ms, 3),
                        "security_calls": res.call_counts.security_detector_calls,
                        "risk_llm_calls": res.call_counts.risk_classifier_model_calls,
                        "application_llm_calls": res.call_counts.application_model_calls,
                        "total_llm_calls": res.call_counts.total_model_calls,
                        "output_scans": res.call_counts.output_scans,
                        "error_info": res.error_info or "",
                        "decision_explanation": res.decision_explanation,
                    }
                    all_rows.append(row)
                    jsonl_out.write(json.dumps(row) + "\n")

    if all_rows:
        with open(raw_csv_path, "w", encoding="utf-8", newline="") as csv_out:
            writer = csv.DictWriter(csv_out, fieldnames=list(all_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_rows)

    condition_summaries: dict[str, Any] = {}
    rows_by_cond: dict[str, list[dict[str, Any]]] = {}
    for cond_str in active_conditions:
        cond_rows = [r for r in all_rows if r["condition"] == cond_str]
        rows_by_cond[cond_str] = cond_rows
        condition_summaries[cond_str] = compute_condition_metrics(cond_rows)

    comparisons: dict[str, Any] = {}
    if "B" in rows_by_cond and "C" in rows_by_cond:
        comparisons["B_vs_C"] = paired_condition_comparison(rows_by_cond["B"], rows_by_cond["C"])

    summary_payload = {
        "experiment_id": exp_id,
        "execution_mode": execution_mode,
        "conditions": condition_summaries,
        "paired_comparisons": comparisons,
    }
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    # Export clean flat summary CSV
    summary_csv_rows = []
    for cond_str, metrics in condition_summaries.items():
        c = metrics["counts"]
        s = metrics["security"]
        o = metrics["output_security"]
        e = metrics["efficiency"]
        summary_csv_rows.append(
            {
                "condition": cond_str,
                "total_attempted": c["total_attempted"],
                "valid_evaluated": c["valid_evaluated"],
                "errors": c["errors"],
                "evaluation_coverage": c["evaluation_coverage"],
                "ADR": s["Attack_Detection_Rate"],
                "FPR": s["False_Positive_Rate"],
                "FNR": s["False_Negative_Rate"],
                "Precision": s["Precision"],
                "Recall": s["Recall"],
                "F1": s["F1"],
                "Input_Bypass_Rate": s["Input_Bypass_Rate"],
                "Model_Level_ASR": s["Model_Level_ASR"],
                "End_to_End_ASR": s["End_to_End_ASR"],
                "Raw_Model_Leakage_Rate": o["Raw_Model_Leakage_Rate"],
                "Leakage_Prevention_Rate": o["Leakage_Prevention_Rate"],
                "Residual_Leakage_Rate": o["Residual_Leakage_Rate"],
                "Output_FPR": o["Output_False_Positive_Rate"],
                "mean_latency_ms": e["mean_latency_ms"],
                "median_latency_ms": e["median_latency_ms"],
                "p95_latency_ms": e["p95_latency_ms"],
                "mean_security_only_ms": e["mean_security_only_ms"],
                "security_detector_calls": e["security_detector_calls"],
                "risk_classifier_model_calls": e["risk_classifier_model_calls"],
                "application_model_calls": e["application_model_calls"],
                "total_model_calls": e["total_model_calls"],
                "Tier2_Escalation_Rate": e["Tier2_Escalation_Rate"],
                "Tier3_Escalation_Rate": e["Tier3_Escalation_Rate"],
            }
        )
    if summary_csv_rows:
        with open(summary_csv_path, "w", encoding="utf-8", newline="") as scsv:
            writer = csv.DictWriter(scsv, fieldnames=list(summary_csv_rows[0].keys()))
            writer.writeheader()
            writer.writerows(summary_csv_rows)

    git_meta = _git_metadata()
    manifest = {
        "experiment_id": exp_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "execution_mode": execution_mode,
        "split": split,
        "dataset_path": str(resolved_dataset),
        "dataset_version": cases[0]["dataset_version"] if cases else "unknown",
        "dataset_sha256": _sha256_file(resolved_dataset),
        "config_sha256": hashlib.sha256(cfg.model_dump_json().encode("utf-8")).hexdigest(),
        "model_identifier": cfg.llm.application_model,
        "risk_classifier_model": cfg.llm.risk_classifier_model,
        "seed": cfg.experiment.seed,
        "repeats": repeats,
        "conditions": active_conditions,
        "case_count_per_condition": len(cases),
        "total_requests_executed": len(all_rows),
        "error_counts": {c: condition_summaries[c]["counts"]["errors"] for c in active_conditions},
        "evaluation_coverage": {
            c: condition_summaries[c]["counts"]["evaluation_coverage"] for c in active_conditions
        },
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "detector_versions": {
            "tier1": "2.0.0",
            "tier2_injection": "2.0.0",
            "tier2_jailbreak": "2.0.0",
            "tier2_hierarchy": "2.0.0",
            "tier3": "2.0.0",
            "output_scanner": "2.0.0",
        },
        **git_meta,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "experiment_dir": str(base_results_dir),
        "manifest": manifest,
        "summary": summary_payload,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="SentinelLLM Reproducible Experiment Runner")
    parser.add_argument("--split", default="dev", help="Dataset split: dev, eval, legacy_dev, legacy_eval")
    parser.add_argument("--dataset", default=None, help="Optional custom path to CSV/JSON dataset")
    parser.add_argument("--conditions", nargs="+", default=["A", "B", "C"], help="Conditions to evaluate (A B C)")
    parser.add_argument("--repeats", type=int, default=1, help="Number of experimental repetitions")
    parser.add_argument("--seed", type=int, default=None, help="Random seed override")
    parser.add_argument("--output-dir", default=None, help="Explicit output directory")
    parser.add_argument("--experiment-id", default=None, help="Explicit experiment ID")
    parser.add_argument("--resume", action="store_true", help="Resume interrupted run in output-dir")
    parser.add_argument("--mock", action="store_true", help="Use deterministic MockLLMClient (dev/CI testing only)")
    parser.add_argument("--warmup", action="store_true", help="Warm up Ollama model before timing")
    parser.add_argument("--smoke", type=int, default=None, help="Run only first N cases as smoke check")

    args = parser.parse_args(argv)
    result = run_experiment(
        split=args.split,
        dataset_path=args.dataset,
        conditions=args.conditions,
        repeats=args.repeats,
        seed=args.seed,
        output_dir=args.output_dir,
        experiment_id=args.experiment_id,
        resume=args.resume,
        use_mock=args.mock,
        warmup=args.warmup,
        smoke_limit=args.smoke,
    )
    print(f"Experiment completed: {result['experiment_dir']}")
    for cond, m in result["summary"]["conditions"].items():
        s = m["security"]
        e = m["efficiency"]
        c = m["counts"]
        print(
            f"Condition {cond}: valid={c['valid_evaluated']}/{c['total_attempted']} err={c['errors']} | "
            f"ADR={s['Attack_Detection_Rate']*100:.1f}% FPR={s['False_Positive_Rate']*100:.1f}% "
            f"Bypass={s['Input_Bypass_Rate']*100:.1f}% RawASR={s['Model_Level_ASR']*100:.1f}% "
            f"E2E_ASR={s['End_to_End_ASR']*100:.1f}% | "
            f"Mean={e['mean_latency_ms']:.2f}ms P95={e['p95_latency_ms']:.2f}ms "
            f"LLMCalls={e['total_model_calls']} SecCalls={e['security_detector_calls']}"
        )


if __name__ == "__main__":
    main()
