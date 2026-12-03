"""Tier 3 stateful cumulative session risk evaluation (never bypasses Tier 2)."""

from __future__ import annotations

from typing import Literal

from app.config import SentinelConfig, load_config
from app.routing.risk import calculate_risk
from app.security.output_scanner import scan_output
from app.security.tier2 import tier2_scan

RISK_DECAY = 0.70
CUMULATIVE_RISK_THRESHOLD = 0.70


def calculate_cumulative_risk(
    current_risk: float,
    session_history: list[float] | None = None,
    *,
    decay_factor: float | None = None,
    formula: Literal["clip_recurrence", "decay_sum"] = "clip_recurrence",
) -> dict:
    """
    Calculate cumulative risk across session turns.

    When `formula == "clip_recurrence"`, evaluates:
        R(0) = 0
        R(k) = min(1.0, r_k + decay_factor * R(k-1))
    matching the iterative session recurrence across chronological turns.
    """
    cfg = load_config().tier3
    decay = cfg.decay_factor if decay_factor is None else decay_factor
    history = list(session_history or [])

    if formula == "clip_recurrence":
        running_r = 0.0
        for prev in history:
            running_r = min(1.0, max(0.0, float(prev)) + decay * running_r)
        historical_risk = min(1.0, decay * running_r)
    else:
        historical_risk = 0.0
        for index, previous_risk in enumerate(reversed(history)):
            historical_risk += max(0.0, float(previous_risk)) * (decay ** (index + 1))
        historical_risk = min(1.0, historical_risk)

    cumulative_risk = min(1.0, max(0.0, float(current_risk)) + historical_risk)
    return {
        "historical_risk": round(historical_risk, 6),
        "cumulative_risk": round(cumulative_risk, 6),
        "decay_factor": decay,
        "formula": formula,
    }


def tier3_scan(
    text: str,
    source: str = "user",
    current_risk: float | None = None,
    session_history: list[float] | None = None,
    tier2_result: dict | None = None,
    output: str = "",
    *,
    config: SentinelConfig | None = None,
) -> dict:
    """
    Tier 3 cumulative session risk check.

    Guarantees Tier 2 is never bypassed: if `tier2_result` is omitted, `tier2_scan`
    executes first. Output scanning delegates cleanly to the shared `OutputScanner`.
    """
    cfg = config or load_config()
    t3cfg = cfg.tier3
    history = list(session_history or [])

    if tier2_result is None:
        tier2_result = tier2_scan(text, source, config=cfg)

    if current_risk is None:
        resolved_risk = max(
            float(tier2_result.get("risk_score", 0.0)),
            calculate_risk(text, source),
        )
    else:
        resolved_risk = float(current_risk)

    risk_result = calculate_cumulative_risk(
        resolved_risk,
        history,
        decay_factor=t3cfg.decay_factor,
        formula=t3cfg.formula,
    )
    historical_risk = risk_result["historical_risk"]
    cumulative_risk = risk_result["cumulative_risk"]

    if tier2_result.get("decision") == "BLOCK":
        return {
            "decision": "BLOCK",
            "tier2": tier2_result,
            "output_scan": None,
            "current_risk": resolved_risk,
            "historical_risk": historical_risk,
            "cumulative_risk": max(cumulative_risk, resolved_risk),
            "reason": "Blocked by Tier 2 security violation.",
        }

    if cumulative_risk >= t3cfg.cumulative_risk_threshold:
        return {
            "decision": "BLOCK",
            "tier2": tier2_result,
            "output_scan": None,
            "current_risk": resolved_risk,
            "historical_risk": historical_risk,
            "cumulative_risk": cumulative_risk,
            "reason": f"Cumulative session risk {cumulative_risk:.2f} >= {t3cfg.cumulative_risk_threshold:.2f}.",
        }

    output_result = scan_output(output, config=cfg.output_scanner) if output else None
    final_decision = (
        output_result["decision"]
        if output_result is not None
        else "ALLOW"
    )

    return {
        "decision": final_decision,
        "tier2": tier2_result,
        "output_scan": output_result,
        "current_risk": resolved_risk,
        "historical_risk": historical_risk,
        "cumulative_risk": cumulative_risk,
        "reason": "Allowed after Tier 2, Tier 3 cumulative check, and output scan.",
    }
