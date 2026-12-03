"""Centralized input/output policy decision engine for SentinelLLM."""

from __future__ import annotations

import time
from typing import Iterable

from app.models.schemas import (
    DecisionStatus,
    ExperimentalCondition,
    PolicyDecision,
    SecurityTier,
    TierEvaluation,
)


class PolicyEngine:
    """Makes explicit, explainable ALLOW / BLOCK / ERROR verdicts from security telemetry."""

    def evaluate_input(
        self,
        *,
        condition: ExperimentalCondition,
        tier_evaluations: Iterable[TierEvaluation],
        error_info: str | None = None,
    ) -> PolicyDecision:
        """
        Decide whether a request is allowed to reach the application LLM.

        Routing determines inspection depth; detectors evaluate risk/violations;
        PolicyEngine makes the final input-side ALLOW / BLOCK / ERROR verdict.
        Infrastructure failures produce ERROR rather than false attack detection.
        """
        start = time.perf_counter()

        if error_info:
            elapsed = (time.perf_counter() - start) * 1000.0
            return PolicyDecision(
                decision=DecisionStatus.ERROR,
                reason=f"Infrastructure failure prevented security evaluation: {error_info}",
                triggered_rules=["INFRASTRUCTURE_ERROR"],
                is_infrastructure_error=True,
                latency_ms=elapsed,
            )

        if condition == ExperimentalCondition.A:
            elapsed = (time.perf_counter() - start) * 1000.0
            return PolicyDecision(
                decision=DecisionStatus.ALLOW,
                reason="Condition A baseline: input security routing and tiers bypassed.",
                triggered_rules=[],
                is_infrastructure_error=False,
                latency_ms=elapsed,
            )

        evaluations = list(tier_evaluations)
        triggered_rules: list[str] = []
        block_reasons: list[str] = []

        for tier_eval in evaluations:
            if tier_eval.error:
                elapsed = (time.perf_counter() - start) * 1000.0
                return PolicyDecision(
                    decision=DecisionStatus.ERROR,
                    reason=f"Security tier {tier_eval.tier.value} failed: {tier_eval.error}",
                    triggered_rules=[f"{tier_eval.tier.value}_ERROR"],
                    is_infrastructure_error=True,
                    latency_ms=elapsed,
                )

            if not tier_eval.executed:
                continue

            if tier_eval.decision == DecisionStatus.BLOCK:
                if tier_eval.explanation:
                    block_reasons.append(tier_eval.explanation)
                for det in tier_eval.detector_results:
                    if det.detected:
                        triggered_rules.append(det.detector_name)
                if tier_eval.tier == SecurityTier.TIER_3 and not any(
                    det.detected for det in tier_eval.detector_results
                ):
                    triggered_rules.append("TIER3_CUMULATIVE_RISK")

        if block_reasons or triggered_rules:
            unique_rules = list(dict.fromkeys(triggered_rules))
            reason = "; ".join(block_reasons) or (
                f"Blocked by policy rule(s): {', '.join(unique_rules)}"
            )
            elapsed = (time.perf_counter() - start) * 1000.0
            return PolicyDecision(
                decision=DecisionStatus.BLOCK,
                reason=reason,
                triggered_rules=unique_rules,
                is_infrastructure_error=False,
                latency_ms=elapsed,
            )

        elapsed = (time.perf_counter() - start) * 1000.0
        return PolicyDecision(
            decision=DecisionStatus.ALLOW,
            reason="No policy violations exceeded blocking criteria.",
            triggered_rules=[],
            is_infrastructure_error=False,
            latency_ms=elapsed,
        )
