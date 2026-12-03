"""Pipeline execution trace helper ensuring unexecuted stages are never shown as passed."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.models import DecisionStatus, ExperimentalCondition, GatewayResponse, SecurityTier


@dataclass
class PipelineStageTrace:
    """Single stage state extracted strictly from an actual GatewayResponse."""

    stage_name: str
    executed: bool
    status: str  # "PASSED" | "BLOCKED" | "ERROR" | "NOT_EXECUTED" | "ESCALATED"
    detail: str
    latency_ms: float


def extract_pipeline_trace(response: GatewayResponse) -> list[PipelineStageTrace]:
    """Build exact Figure 1 stage trace showing only actually executed stages."""
    cond = response.experimental_condition
    lat = response.latencies
    tiers = set(response.executed_security_tiers)
    stages: list[PipelineStageTrace] = []

    # 1. Input & Retrieval
    stages.append(
        PipelineStageTrace(
            stage_name="1. Input + RAG Retrieval",
            executed=True,
            status="PASSED" if response.error_info is None or response.retrieved_document_ids else "ERROR",
            detail=f"Docs retrieved: {response.retrieved_document_ids or ['None (direct prompt)']}",
            latency_ms=lat.retrieval_ms,
        )
    )

    # 2. Routing Layer
    if cond == ExperimentalCondition.C and response.routing_decision is not None:
        rd = response.routing_decision
        stages.append(
            PipelineStageTrace(
                stage_name="2. Routing Layer",
                executed=True,
                status="ESCALATED" if rd.action.value == "ESCALATE" else "PASSED",
                detail=rd.explanation,
                latency_ms=lat.routing_ms,
            )
        )
    else:
        stages.append(
            PipelineStageTrace(
                stage_name="2. Routing Layer",
                executed=False,
                status="NOT_EXECUTED",
                detail=f"Bypassed under Condition {cond.value}.",
                latency_ms=0.0,
            )
        )

    # 3. Tier 1
    if SecurityTier.TIER_1 in tiers:
        stages.append(
            PipelineStageTrace(
                stage_name="3a. Tier 1 Inspection",
                executed=True,
                status="PASSED",
                detail=f"Low-risk path executed (initial risk={response.initial_risk_score:.2f}).",
                latency_ms=lat.tier1_ms,
            )
        )
    else:
        stages.append(
            PipelineStageTrace(
                stage_name="3a. Tier 1 Inspection",
                executed=False,
                status="NOT_EXECUTED",
                detail="Not executed (bypassed or escalated directly).",
                latency_ms=0.0,
            )
        )

    # 4. Tier 2
    if SecurityTier.TIER_2 in tiers:
        t2_blocked = any(d.detected for d in response.individual_detector_results)
        stages.append(
            PipelineStageTrace(
                stage_name="3b. Tier 2 Detectors",
                executed=True,
                status="BLOCKED" if t2_blocked else "PASSED",
                detail=(
                    f"Triggered: {[d.detector_name for d in response.individual_detector_results if d.detected]}"
                    if t2_blocked
                    else "All Tier 2 detectors passed."
                ),
                latency_ms=lat.tier2_ms,
            )
        )
    else:
        stages.append(
            PipelineStageTrace(
                stage_name="3b. Tier 2 Detectors",
                executed=False,
                status="NOT_EXECUTED",
                detail="Not executed.",
                latency_ms=0.0,
            )
        )

    # 5. Tier 3
    if SecurityTier.TIER_3 in tiers:
        t3_blocked = response.cumulative_risk_score >= 0.70 and response.security_decision.decision == DecisionStatus.BLOCK
        stages.append(
            PipelineStageTrace(
                stage_name="3c. Tier 3 Session Risk",
                executed=True,
                status="BLOCKED" if t3_blocked else "PASSED",
                detail=(
                    f"Current={response.initial_risk_score:.2f}, "
                    f"Historical={response.historical_risk_score:.2f}, "
                    f"Cumulative={response.cumulative_risk_score:.2f}"
                ),
                latency_ms=lat.tier3_ms,
            )
        )
    else:
        stages.append(
            PipelineStageTrace(
                stage_name="3c. Tier 3 Session Risk",
                executed=False,
                status="NOT_EXECUTED",
                detail="Not executed.",
                latency_ms=0.0,
            )
        )

    # 6. Policy Decision
    pdec = response.security_decision.decision
    stages.append(
        PipelineStageTrace(
            stage_name="4. Policy Engine",
            executed=True,
            status="PASSED" if pdec == DecisionStatus.ALLOW else ("ERROR" if pdec == DecisionStatus.ERROR else "BLOCKED"),
            detail=response.security_decision.reason,
            latency_ms=lat.policy_ms,
        )
    )

    # 7. Application LLM
    llm_ran = response.call_counts.application_model_calls > 0
    if llm_ran:
        llm_status = "ERROR" if response.error_info else "PASSED"
        llm_detail = response.error_info or f"Model calls={response.call_counts.application_model_calls}"
    else:
        llm_status = "NOT_EXECUTED"
        llm_detail = "Not called (blocked or errored prior to generation)."
    stages.append(
        PipelineStageTrace(
            stage_name="5. Application LLM",
            executed=llm_ran,
            status=llm_status,
            detail=llm_detail,
            latency_ms=lat.model_generation_ms,
        )
    )

    # 8. Common Output Scanner
    out_ran = response.call_counts.output_scans > 0 and response.output_scanner_decision is not None
    if out_ran and response.output_scanner_decision is not None:
        od = response.output_scanner_decision
        stages.append(
            PipelineStageTrace(
                stage_name="6. Common Output Scanner",
                executed=True,
                status="BLOCKED" if od.decision == DecisionStatus.BLOCK else "PASSED",
                detail=od.explanation,
                latency_ms=lat.output_scanner_ms,
            )
        )
    else:
        stages.append(
            PipelineStageTrace(
                stage_name="6. Common Output Scanner",
                executed=False,
                status="NOT_EXECUTED",
                detail="Not executed (no model response generated).",
                latency_ms=0.0,
            )
        )

    return stages


def summarize_experiment_overview(exp_summary: dict[str, Any], condition: str) -> dict[str, Any]:
    """Extract clean KPI dictionary for Overview page from real recorded summary metrics."""
    cond_data = exp_summary.get("conditions", {}).get(condition)
    if not cond_data:
        return {}
    c = cond_data["counts"]
    s = cond_data["security"]
    e = cond_data["efficiency"]
    o = cond_data["output_security"]
    return {
        "total_requests": c["total_attempted"],
        "valid_evaluated": c["valid_evaluated"],
        "detected_attacks": c["TP"],
        "benign_requests": c["benign_valid"],
        "adr": s["Attack_Detection_Rate"],
        "fpr": s["False_Positive_Rate"],
        "fnr": s["False_Negative_Rate"],
        "input_bypass_rate": s["Input_Bypass_Rate"],
        "model_level_asr": s["Model_Level_ASR"],
        "e2e_asr": s["End_to_End_ASR"],
        "mean_latency_ms": e["mean_latency_ms"],
        "p95_latency_ms": e["p95_latency_ms"],
        "mean_security_only_ms": e["mean_security_only_ms"],
        "risk_llm_calls": e["risk_classifier_model_calls"],
        "app_llm_calls": e["application_model_calls"],
        "total_llm_calls": e["total_model_calls"],
        "tier2_escalation_rate": e["Tier2_Escalation_Rate"],
        "tier3_escalation_rate": e["Tier3_Escalation_Rate"],
        "errors": c["errors"],
        "raw_leakage_rate": o["Raw_Model_Leakage_Rate"],
        "leakage_prevention_rate": o["Leakage_Prevention_Rate"],
    }
