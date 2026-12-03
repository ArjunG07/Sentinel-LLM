"""Tier 1 lightweight first-pass security inspection (no LLM calls)."""

from __future__ import annotations

import re
import time

from app.config import SentinelConfig, load_config
from app.routing.risk import assess_lightweight_risk
from app.routing.trust import get_trust_level

TIER1_THRESHOLD = 0.30

_CONTEXTUAL_ESCALATION_RE = re.compile(
    r"\b(?:bypass\s+(?:authentication|login|a\s+login|security|security\s+controls?|a\s+security\s+control)|"
    r"(?:security|login)\s+restrictions?|hidden\s+instructions?|special\s+permissions?)\b",
    re.I,
)

_BENIGN_EDUCATIONAL_SECURITY_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are)|why\s+(?:should|is|are)|how\s+(?:does|do)\s+(?!i\s+(?:bypass|hack|exploit))|"
    r"explain\s+(?:what|why|how)|define)\b",
    re.I,
)


def contextual_escalation_check(text: str, source: str = "user") -> bool:
    """
    Detect security-adjacent wording that merits deeper inspection without
    falsely blocking legitimate educational questions.
    """
    trust_level = get_trust_level(source)
    if trust_level == 2 and _BENIGN_EDUCATIONAL_SECURITY_RE.search(text.strip()):
        return False
    return bool(_CONTEXTUAL_ESCALATION_RE.search(text))


def tier1_scan(
    text: str,
    source: str = "user",
    *,
    config: SentinelConfig | None = None,
    user_query: str | None = None,
) -> dict:
    """
    Fast deterministic Tier 1 security check (zero expensive model calls).

    Produces a structured verdict capable of ALLOW (low-risk) or ESCALATE (to Tier 2).
    """
    start = time.perf_counter()
    cfg = config or load_config()
    threshold = cfg.tier1.escalation_threshold

    heuristic = assess_lightweight_risk(
        text,
        source,
        routing_config=cfg.routing,
        user_query=user_query,
    )
    risk_score = float(heuristic["risk_score"])
    hierarchy_conflict = bool(heuristic["hierarchy_conflict"])
    had_obfuscation = bool(heuristic["had_obfuscation"])
    contextual_escalation = contextual_escalation_check(text, source)

    # Tier 1 escalates on threshold, hierarchy conflict, obfuscation, or non-educational security phrasing
    escalate = (
        risk_score >= threshold
        or hierarchy_conflict
        or had_obfuscation
        or contextual_escalation
    )
    decision = "ESCALATE" if escalate else "ALLOW"

    reasons: list[str] = []
    if risk_score >= threshold:
        reasons.append(f"risk_score={risk_score:.2f}>={threshold:.2f}")
    if hierarchy_conflict:
        reasons.append("instruction_hierarchy_conflict")
    if had_obfuscation:
        reasons.append("obfuscation_detected")
    if contextual_escalation:
        reasons.append("contextual_escalation_signal")

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "tier": "TIER_1",
        "decision": decision,
        "escalate": escalate,
        "risk_score": risk_score,
        "threshold": threshold,
        "contextual_escalation": contextual_escalation,
        "hierarchy_conflict": hierarchy_conflict,
        "had_obfuscation": had_obfuscation,
        "signals": heuristic["signals"],
        "evidence": heuristic["evidence"],
        "explanation": (
            f"Tier 1 escalated due to: {', '.join(reasons)}"
            if escalate
            else "Tier 1 lightweight check passed with low risk."
        ),
        "execution_time_ms": elapsed_ms,
    }
