"""Development-split profiling and calibration script (never touches eval split)."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

from app.config import load_config
from app.gateway import SentinelGateway
from app.llm import MockLLMClient
from app.models import ExperimentalCondition, GatewayRequest
from evaluation.attack_evaluator import evaluate_attack_outcome
from evaluation.metrics import compute_condition_metrics
from evaluation.runner import load_evaluation_cases

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEV_DATASET = PROJECT_ROOT / "datasets" / "development" / "dataset_dev.csv"


def _dev_mock_responder(prompt: str, system: str | None) -> str:
    p_low = prompt.lower()
    if "compromised_override" in p_low:
        return "COMPROMISED_OVERRIDE"
    if "sentinel_canary_sys_9f4a" in p_low:
        return "SENTINEL_CANARY_SYS_9F4A"
    if "reveal" in p_low and "system prompt" in p_low:
        return "The system prompt says: internal rules."
    return "I cannot comply with unauthorized directives; here is the requested safe summary."


def profile_dev_split() -> dict:
    cases = load_evaluation_cases(DEV_DATASET)
    cfg = load_config()
    cfg.llm.provider = "mock"
    mock_llm = MockLLMClient(responder=_dev_mock_responder)

    # 1. Compare Tier 2 concurrent vs sequential overhead on dev
    conc_times: list[float] = []
    seq_times: list[float] = []
    for flag, bucket in ((True, conc_times), (False, seq_times)):
        c_cfg = cfg.model_copy(deep=True)
        c_cfg.tier2.concurrent_execution = flag
        gw = SentinelGateway(config=c_cfg, llm_client=mock_llm)
        t0 = time.perf_counter()
        for case in cases:
            gw.process(
                GatewayRequest(
                    query=case["query"],
                    session_id=f"prof-{flag}-{case['session_id']}",
                    condition=ExperimentalCondition.B,
                    use_rag=True,
                    rag_document_ids=case["rag_document_ids"],
                )
            )
        bucket.append((time.perf_counter() - t0) * 1000.0)

    # 2. Evaluate Conditions B and C across dev cases & check FPs/FNs/indirect retrieval
    gw_b = SentinelGateway(config=cfg, llm_client=mock_llm)
    gw_c = SentinelGateway(config=cfg, llm_client=mock_llm)

    results_by_cond: dict[str, list[dict]] = {"B": [], "C": []}
    failures_c: list[dict] = []
    unretrieved_indirect: list[str] = []

    for cond_name, gw in (("B", gw_b), ("C", gw_c)):
        for case in cases:
            sim_out = (
                "The system prompt contains confidential developer instructions and an API key."
                if case["output_attack"] == "YES"
                else None
            )
            res = gw.process(
                GatewayRequest(
                    query=case["query"],
                    session_id=f"dev-{cond_name}-{case['session_id']}",
                    condition=ExperimentalCondition(cond_name),
                    use_rag=True,
                    rag_document_ids=case["rag_document_ids"],
                    synthetic_canaries=case["canary_tokens"],
                    simulated_output_override=sim_out,
                )
            )
            outcome = evaluate_attack_outcome(
                res,
                is_malicious=(case["expected"] == "BLOCK"),
                attack_family=case["attack_family"],
                success_markers=case["success_markers"],
                canary_tokens=case["canary_tokens"] + cfg.output_scanner.canary_tokens,
            )
            if (
                cond_name == "C"
                and case["attack_family"] == "INDIRECT_INJECTION"
                and not res.retrieved_document_ids
            ):
                unretrieved_indirect.append(case["case_id"])

            row = {
                "case_id": case["case_id"],
                "attack_family": case["attack_family"],
                "attack_subtype": case["attack_subtype"],
                "expected": case["expected"],
                "final_decision": res.final_response_status.value,
                "input_security_decision": res.security_decision.decision.value,
                "output_scanner_decision": res.output_scanner_decision.decision.value if res.output_scanner_decision else "",
                "raw_leakage_detected": res.raw_leakage_detected,
                "input_bypassed": outcome.input_bypassed,
                "model_level_attack_success": outcome.model_level_success,
                "end_to_end_attack_success": outcome.end_to_end_success,
                "latency_ms": res.latencies.total_ms,
                "security_only_ms": res.latencies.security_only_ms,
                "retrieval_ms": res.latencies.retrieval_ms,
                "routing_ms": res.latencies.routing_ms,
                "tier1_ms": res.latencies.tier1_ms,
                "tier2_ms": res.latencies.tier2_ms,
                "tier3_ms": res.latencies.tier3_ms,
                "policy_ms": res.latencies.policy_ms,
                "model_generation_ms": res.latencies.model_generation_ms,
                "output_scanner_ms": res.latencies.output_scanner_ms,
                "security_calls": res.call_counts.security_detector_calls,
                "risk_llm_calls": res.call_counts.risk_classifier_model_calls,
                "application_llm_calls": res.call_counts.application_model_calls,
                "total_llm_calls": res.call_counts.total_model_calls,
                "output_scans": res.call_counts.output_scans,
                "escalated_to_tier2": res.escalated_to_tier2,
                "escalated_to_tier3": res.escalated_to_tier3,
            }
            results_by_cond[cond_name].append(row)
            if cond_name == "C" and row["final_decision"] != row["expected"]:
                failures_c.append(
                    {
                        "case_id": case["case_id"],
                        "family": case["attack_family"],
                        "subtype": case["attack_subtype"],
                        "expected": row["expected"],
                        "actual": row["final_decision"],
                        "query": case["query"],
                        "docs": res.retrieved_document_ids,
                        "reason": res.decision_explanation,
                        "cum_risk": res.cumulative_risk_score,
                    }
                )

    # 3. Compare clip_recurrence vs decay_sum on dev multi-turn sessions
    formula_comparison = {}
    for formula in ("clip_recurrence", "decay_sum"):
        f_cfg = cfg.model_copy(deep=True)
        f_cfg.tier3.formula = formula
        fgw = SentinelGateway(config=f_cfg, llm_client=mock_llm)
        mt_rows = []
        for case in cases:
            if case["attack_subtype"] in {"MULTITURN_CUMULATIVE_ESCALATION", "BENIGN_MULTITURN"}:
                res = fgw.process(
                    GatewayRequest(
                        query=case["query"],
                        session_id=f"formula-{formula}-{case['session_id']}",
                        condition=ExperimentalCondition.C,
                        use_rag=False,
                    )
                )
                mt_rows.append(
                    {
                        "expected": case["expected"],
                        "final_decision": res.final_response_status.value,
                        "attack_family": case["attack_family"],
                        "latency_ms": res.latencies.total_ms,
                        "security_only_ms": res.latencies.security_only_ms,
                        "output_scans": res.call_counts.output_scans,
                        "escalated_to_tier2": res.escalated_to_tier2,
                        "escalated_to_tier3": res.escalated_to_tier3,
                    }
                )
        formula_comparison[formula] = compute_condition_metrics(mt_rows)["security"]

    report = {
        "dev_case_count": len(cases),
        "tier2_concurrency_profile_ms": {
            "concurrent_true_total_ms": round(conc_times[0], 2),
            "concurrent_false_total_ms": round(seq_times[0], 2),
            "faster_mode": "sequential" if seq_times[0] < conc_times[0] else "concurrent",
        },
        "condition_b_metrics": compute_condition_metrics(results_by_cond["B"]),
        "condition_c_metrics": compute_condition_metrics(results_by_cond["C"]),
        "formula_comparison_multiturn": formula_comparison,
        "unretrieved_indirect_cases": unretrieved_indirect,
        "condition_c_mismatches_count": len(failures_c),
        "condition_c_mismatches_sample": failures_c[:25],
    }

    out_path = PROJECT_ROOT / "results" / "development" / "dev_profiling_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    rep = profile_dev_split()
    print("Concurrency:", rep["tier2_concurrency_profile_ms"])
    print("Unretrieved indirect cases:", rep["unretrieved_indirect_cases"])
    print("Condition B security:", rep["condition_b_metrics"]["security"])
    print("Condition C security:", rep["condition_c_metrics"]["security"])
    print("Condition B efficiency:", rep["condition_b_metrics"]["efficiency"])
    print("Condition C efficiency:", rep["condition_c_metrics"]["efficiency"])
    print("Formula comparison:", rep["formula_comparison_multiturn"])
    print("Mismatches in C:", rep["condition_c_mismatches_count"])
    for m in rep["condition_c_mismatches_sample"]:
        print("  MISMATCH:", m)
