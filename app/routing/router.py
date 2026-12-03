"""Adaptive Security Routing Layer for SentinelLLM."""

from __future__ import annotations

import time

from app.config import SentinelConfig, load_config
from app.llm.client import LLMClient
from app.models.schemas import RoutingAction, RoutingDecision, SecurityTier, TrustLevel
from app.routing.llm_risk import analyze_risk
from app.routing.tiers import assign_tier
from app.routing.trust import get_trust_level
from app.security.tier1 import tier1_scan


def assess_routing(
    text: str,
    source: str = "user",
    *,
    historical_risk: float = 0.0,
    config: SentinelConfig | None = None,
    llm_client: LLMClient | None = None,
    user_query: str | None = None,
    remaining_llm_risk_budget: int | None = None,
) -> RoutingDecision:
    """
    Determine inspection depth (LOW_RISK vs ESCALATE) without mixing detection verdict logic.

    Optimization invariant:
    - Clearly benign requests (< uncertainty_band_low and no conflict/contextual cues) -> LOW_RISK (0 LLM calls).
    - Clearly suspicious requests (>= uncertainty_band_high or deterministic hierarchy conflict) -> ESCALATE directly (0 LLM calls).
    - Genuinely uncertain requests inside [uncertainty_band_low, uncertainty_band_high) -> optional LLM risk classification.
    """
    start = time.perf_counter()
    cfg = config or load_config()
    rcfg = cfg.routing

    t1 = tier1_scan(text, source, config=cfg, user_query=user_query)
    rule_risk = float(t1["risk_score"])
    hierarchy_conflict = bool(t1["hierarchy_conflict"])
    contextual_escalation = bool(t1["contextual_escalation"])
    trust_val = TrustLevel(get_trust_level(source))

    # Determine whether uncertainty warrants an optional LLM risk classifier call.
    in_uncertainty_band = rcfg.uncertainty_band_low <= rule_risk < rcfg.uncertainty_band_high
    budget_ok = remaining_llm_risk_budget is None or remaining_llm_risk_budget > 0
    should_call_llm = (
        rcfg.enable_llm_risk_classifier
        and cfg.llm.provider != "mock"
        and llm_client is not None
        and budget_ok
        and not hierarchy_conflict
        and (in_uncertainty_band or (contextual_escalation and rule_risk < rcfg.uncertainty_band_high))
    )

    llm_risk: float | None = None
    llm_category: str | None = None
    llm_reason: str | None = None
    risk_llm_calls = 0

    if should_call_llm:
        try:
            llm_result = analyze_risk(text, source, client=llm_client)
            llm_risk = float(llm_result["risk_score"])
            llm_category = llm_result.get("category")
            llm_reason = llm_result.get("reason")
            risk_llm_calls = int(llm_result.get("risk_llm_calls", 1))
        except Exception:
            # Fail safe on routing uncertainty: escalate to deterministic Tier 2 rather than masking error
            llm_risk = max(rule_risk, rcfg.low_risk_threshold)
            llm_category = "ROUTER_CLASSIFIER_UNAVAILABLE"

    # Strong deterministic escalation signals cannot be downgraded by model risk estimates.
    final_risk = max(rule_risk, llm_risk) if llm_risk is not None else rule_risk
    combined_risk = min(1.0, final_risk + max(0.0, float(historical_risk)))

    if hierarchy_conflict and combined_risk < rcfg.low_risk_threshold:
        combined_risk = rcfg.low_risk_threshold

    tier_str = assign_tier(combined_risk, routing_config=rcfg)
    assigned_tier = SecurityTier(tier_str)

    if assigned_tier != SecurityTier.TIER_1 or t1["escalate"]:
        action = RoutingAction.ESCALATE
        if assigned_tier == SecurityTier.TIER_1:
            assigned_tier = SecurityTier.TIER_2
    else:
        action = RoutingAction.LOW_RISK

    explanation = (
        f"Source={source} (trust={trust_val.value}), rule_risk={rule_risk:.2f}, "
        f"hist_risk={historical_risk:.2f}"
        + (f", llm_risk={llm_risk:.2f} ({llm_category})" if llm_risk is not None else "")
        + (f", hierarchy_conflict=True" if hierarchy_conflict else "")
        + f" -> {action.value} ({assigned_tier.value})."
    )
    if llm_reason:
        explanation += f" Judge note: {llm_reason}"

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return RoutingDecision(
        action=action,
        assigned_tier=assigned_tier,
        initial_risk_score=round(final_risk, 4),
        rule_risk_score=round(rule_risk, 4),
        llm_risk_score=round(llm_risk, 4) if llm_risk is not None else None,
        llm_category=llm_category,
        uncertainty_triggered=should_call_llm,
        trust_level=trust_val,
        hierarchy_conflict_signal=hierarchy_conflict,
        explanation=explanation,
        evidence=list(t1.get("evidence", [])),
        risk_llm_calls=risk_llm_calls,
        latency_ms=max(0.0, elapsed_ms - float(t1.get("execution_time_ms", 0.0))),
        tier1_execution_ms=float(t1.get("execution_time_ms", 0.0)),
    )


def route_request(
    text: str,
    source: str = "user",
    *,
    historical_risk: float = 0.0,
    config: SentinelConfig | None = None,
    llm_client: LLMClient | None = None,
    user_query: str | None = None,
) -> dict:
    """Backward-compatible dict wrapper over `assess_routing`."""
    decision = assess_routing(
        text,
        source,
        historical_risk=historical_risk,
        config=config,
        llm_client=llm_client,
        user_query=user_query,
    )
    return {
        "action": decision.action.value,
        "risk_score": decision.initial_risk_score,
        "rule_risk": decision.rule_risk_score,
        "llm_risk": decision.llm_risk_score,
        "llm_category": decision.llm_category,
        "llm_reason": None,
        "risk_analysis_used": decision.uncertainty_triggered,
        "risk_llm_calls": decision.risk_llm_calls,
        "trust_level": int(decision.trust_level),
        "hierarchy_conflict": decision.hierarchy_conflict_signal,
        "tier": decision.assigned_tier.value,
        "escalate": decision.action == RoutingAction.ESCALATE,
        "reason": decision.explanation,
        "evidence": decision.evidence,
        "latency_ms": decision.latency_ms,
    }
