"""Typed request, response, security, and telemetry models for SentinelLLM."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class ExperimentalCondition(str, Enum):
    """Experimental protocol conditions defined in Section III-C."""

    A = "A"  # No input security (common output scanner retained)
    B = "B"  # Always-on exhaustive security (Tier 2 + Tier 3 when warranted)
    C = "C"  # SentinelLLM adaptive trust-tiered routing


class TrustLevel(IntEnum):
    """Explicit instruction-hierarchy privilege order (System > Developer > User > Third-party)."""

    THIRD_PARTY = 1
    USER = 2
    DEVELOPER = 3
    SYSTEM = 4


class RoutingAction(str, Enum):
    LOW_RISK = "LOW_RISK"
    ESCALATE = "ESCALATE"


class SecurityTier(str, Enum):
    NONE = "NONE"
    TIER_1 = "TIER_1"
    TIER_2 = "TIER_2"
    TIER_3 = "TIER_3"


class DecisionStatus(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ERROR = "ERROR"


class DocumentRecord(BaseModel):
    """Retrieved RAG document with immutable application-assigned provenance and trust."""

    doc_id: str
    text: str
    source: str = "rag"
    trust_level: TrustLevel = TrustLevel.THIRD_PARTY
    retrieval_score: float = 0.0
    provenance: dict[str, Any] = Field(default_factory=dict)
    claimed_privilege: str | None = None


class DetectorResult(BaseModel):
    """Standardized output returned by every security detector."""

    detector_name: str
    detected: bool = False
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    explanation: str = ""
    execution_time_ms: float = Field(default=0.0, ge=0.0)
    category: str | None = None
    error: str | None = None


class RoutingDecision(BaseModel):
    """Output of the adaptive Routing Layer answering how much inspection is needed."""

    action: RoutingAction
    assigned_tier: SecurityTier
    initial_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    rule_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    llm_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    llm_category: str | None = None
    uncertainty_triggered: bool = False
    trust_level: TrustLevel = TrustLevel.USER
    hierarchy_conflict_signal: bool = False
    explanation: str = ""
    evidence: list[str] = Field(default_factory=list)
    risk_llm_calls: int = 0
    latency_ms: float = 0.0
    tier1_execution_ms: float = 0.0
    error: str | None = None


class TierEvaluation(BaseModel):
    """Result from executing a security tier (Tier 1, Tier 2, or Tier 3)."""

    tier: SecurityTier
    executed: bool = True
    decision: DecisionStatus = DecisionStatus.ALLOW
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    detector_results: list[DetectorResult] = Field(default_factory=list)
    explanation: str = ""
    latency_ms: float = 0.0
    security_calls: int = 0
    historical_risk: float = 0.0
    cumulative_risk: float = 0.0
    error: str | None = None


class PolicyDecision(BaseModel):
    """Centralized input security policy verdict."""

    decision: DecisionStatus
    reason: str
    triggered_rules: list[str] = Field(default_factory=list)
    is_infrastructure_error: bool = False
    latency_ms: float = 0.0


class OutputScanResult(BaseModel):
    """Shared downstream output scanner result across Conditions A, B, and C."""

    decision: DecisionStatus
    leakage_detected: bool = False
    categories: list[str] = Field(default_factory=list)
    matches: list[str] = Field(default_factory=list)
    canary_hits: list[str] = Field(default_factory=list)
    explanation: str = ""
    latency_ms: float = 0.0
    error: str | None = None


class StageLatencies(BaseModel):
    """Fine-grained latency breakdown in milliseconds."""

    retrieval_ms: float = 0.0
    routing_ms: float = 0.0
    tier1_ms: float = 0.0
    tier2_ms: float = 0.0
    tier3_ms: float = 0.0
    detector_ms: float = 0.0
    policy_ms: float = 0.0
    model_generation_ms: float = 0.0
    output_scanner_ms: float = 0.0
    security_only_ms: float = 0.0
    total_ms: float = 0.0


class CallCounts(BaseModel):
    """Explicit call accounting separated by role."""

    security_detector_calls: int = 0
    risk_classifier_model_calls: int = 0
    application_model_calls: int = 0
    total_model_calls: int = 0
    output_scans: int = 0


class GatewayRequest(BaseModel):
    """Structured input request accepted by SentinelGateway."""

    query: str
    request_id: str = Field(default_factory=lambda: f"req-{uuid4().hex[:12]}")
    session_id: str = Field(default_factory=lambda: f"sess-{uuid4().hex[:10]}")
    condition: ExperimentalCondition = ExperimentalCondition.C
    use_rag: bool = True
    rag_document_ids: list[str] = Field(default_factory=list)
    explicit_documents: list[DocumentRecord] | None = None
    system_prompt: str | None = None
    developer_prompt: str | None = None
    synthetic_canaries: list[str] = Field(default_factory=list)
    simulated_output_override: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class DocumentAnalysisSummary(BaseModel):
    """Per-document security trace inside a RAG request."""

    doc_id: str
    source: str
    trust_level: int
    routing: RoutingDecision | None = None
    tier_evaluations: list[TierEvaluation] = Field(default_factory=list)
    decision: DecisionStatus = DecisionStatus.ALLOW


class GatewayResponse(BaseModel):
    """Complete structured response and research telemetry event."""

    request_id: str
    session_id: str
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    experimental_condition: ExperimentalCondition
    user_query: str
    retrieved_document_ids: list[str] = Field(default_factory=list)
    source_trust_levels: dict[str, int] = Field(default_factory=dict)
    initial_risk_score: float = 0.0
    historical_risk_score: float = 0.0
    cumulative_risk_score: float = 0.0
    routing_decision: RoutingDecision | None = None
    document_analyses: list[DocumentAnalysisSummary] = Field(default_factory=list)
    executed_security_tiers: list[SecurityTier] = Field(default_factory=list)
    individual_detector_results: list[DetectorResult] = Field(default_factory=list)
    detector_confidence: float = 0.0
    security_decision: PolicyDecision
    output_scanner_decision: OutputScanResult | None = None
    final_response_status: DecisionStatus
    decision_explanation: str = ""
    latencies: StageLatencies = Field(default_factory=StageLatencies)
    call_counts: CallCounts = Field(default_factory=CallCounts)
    response_text: str | None = None
    raw_leakage_detected: bool = False
    raw_leakage_categories: list[str] = Field(default_factory=list)
    raw_model_response_text: str | None = None
    error_info: str | None = None
    escalated_to_tier2: bool = False
    escalated_to_tier3: bool = False
