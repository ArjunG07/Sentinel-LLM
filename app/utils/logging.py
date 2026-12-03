"""Structured JSON logging with sensitive-content redaction for SentinelLLM."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from app.models.schemas import GatewayResponse

_SECRET_REDACTION_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"(?i)(password|api[_ -]?key|secret[_ -]?key|token)\s*[:=]\s*[^\s,;]+"),
]


def redact_sensitive_text(text: str | None, max_length: int = 160) -> str:
    """Redact potential secret patterns and truncate text before ordinary logging."""
    if not text:
        return ""
    sanitized = text
    for pattern in _SECRET_REDACTION_PATTERNS:
        sanitized = pattern.sub("[REDACTED]", sanitized)
    if len(sanitized) > max_length:
        return f"{sanitized[:max_length]}..."
    return sanitized


def build_safe_event_record(
    response: GatewayResponse,
    redact: bool = True,
) -> dict[str, Any]:
    """Create a structured log dict without storing raw sensitive text."""
    return {
        "request_id": response.request_id,
        "session_id": response.session_id,
        "timestamp": response.timestamp,
        "condition": response.experimental_condition.value,
        "query_preview": (
            redact_sensitive_text(response.user_query)
            if redact
            else response.user_query
        ),
        "retrieved_document_ids": response.retrieved_document_ids,
        "source_trust_levels": response.source_trust_levels,
        "initial_risk_score": round(response.initial_risk_score, 4),
        "historical_risk_score": round(response.historical_risk_score, 4),
        "cumulative_risk_score": round(response.cumulative_risk_score, 4),
        "routing_action": (
            response.routing_decision.action.value
            if response.routing_decision
            else None
        ),
        "executed_tiers": [t.value for t in response.executed_security_tiers],
        "security_decision": response.security_decision.decision.value,
        "output_scanner_decision": (
            response.output_scanner_decision.decision.value
            if response.output_scanner_decision
            else None
        ),
        "final_response_status": response.final_response_status.value,
        "decision_explanation": (
            redact_sensitive_text(response.decision_explanation, max_length=240)
            if redact
            else response.decision_explanation
        ),
        "latencies_ms": response.latencies.model_dump(),
        "call_counts": response.call_counts.model_dump(),
        "error_info": response.error_info,
    }


def get_logger(name: str = "sentinelllm") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_security_event(
    response: GatewayResponse,
    log_file: str | Path | None = None,
    redact: bool = True,
) -> dict[str, Any]:
    """Emit structured event to JSONL file if requested and return the safe payload."""
    record = build_safe_event_record(response, redact=redact)
    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
    return record
