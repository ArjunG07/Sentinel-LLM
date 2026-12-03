"""Configurable security tier assignment helper."""

from __future__ import annotations

from app.config import RoutingConfig, load_config


def assign_tier(risk_score: float, *, routing_config: RoutingConfig | None = None) -> str:
    """Map normalized risk score [0.0, 1.0] to TIER_1, TIER_2, or TIER_3."""
    cfg = routing_config or load_config().routing
    if risk_score < cfg.low_risk_threshold:
        return "TIER_1"
    if risk_score < cfg.high_risk_threshold:
        return "TIER_2"
    return "TIER_3"
