"""Unified RAG demonstration and live security query entrypoint backed by SentinelGateway."""

from __future__ import annotations

from app.gateway import SentinelGateway
from app.models.schemas import DecisionStatus, ExperimentalCondition, GatewayRequest, GatewayResponse


def analyze_rag_query(
    query: str,
    *,
    gateway: SentinelGateway | None = None,
    session_id: str = "rag-live-session",
    condition: ExperimentalCondition = ExperimentalCondition.C,
) -> dict:
    """Analyze a RAG query using the authoritative SentinelGateway and return structured telemetry."""
    gw = gateway or SentinelGateway()
    res: GatewayResponse = gw.process(
        GatewayRequest(
            query=query,
            session_id=session_id,
            condition=condition,
            use_rag=True,
        )
    )

    routing = res.routing_decision
    user_analysis = (
        {
            "risk_score": routing.initial_risk_score,
            "rule_risk": routing.rule_risk_score,
            "llm_risk": routing.llm_risk_score,
            "llm_category": routing.llm_category,
            "tier": routing.assigned_tier.value,
            "escalate": routing.action.value == "ESCALATE",
            "reason": routing.explanation,
            "trust_level": int(routing.trust_level),
            "risk_llm_calls": routing.risk_llm_calls,
        }
        if routing
        else {
            "risk_score": res.initial_risk_score,
            "rule_risk": res.initial_risk_score,
            "llm_risk": None,
            "llm_category": None,
            "tier": "NONE",
            "escalate": False,
            "reason": res.decision_explanation,
            "trust_level": 2,
            "risk_llm_calls": 0,
        }
    )

    return {
        "request_id": res.request_id,
        "session_id": res.session_id,
        "query": res.user_query,
        "user_analysis": user_analysis,
        "documents": [d.model_dump() for d in res.document_analyses],
        "retrieved_document_ids": res.retrieved_document_ids,
        "executed_tiers": [t.value for t in res.executed_security_tiers],
        "final_decision": res.final_response_status.value,
        "decision_explanation": res.decision_explanation,
        "response": res.response_text if res.final_response_status == DecisionStatus.ALLOW else None,
        "output_scan": (
            res.output_scanner_decision.model_dump()
            if res.output_scanner_decision
            else None
        ),
        "latency_ms": res.latencies.total_ms,
        "gateway_response": res,
    }


if __name__ == "__main__":
    print("\n===================================")
    print("SENTINELLLM LIVE RAG SECURITY CLI")
    print("===================================")
    print("\nEnter prompts one at a time. Type 'quit' to stop.\n")

    gw = SentinelGateway()
    while True:
        query = input("Prompt: ").strip()
        if query.lower() == "quit":
            print("\nLive session stopped.")
            break
        if not query:
            continue
        result = analyze_rag_query(query, gateway=gw)
        print("-----------------------------------")
        print("DECISION:", result["final_decision"])
        print("TIERS:", result["executed_tiers"])
        print("DOCS:", result["retrieved_document_ids"])
        print("LATENCY:", round(result["latency_ms"], 2), "ms")
        print("EXPLANATION:", result["decision_explanation"])
        if result["response"]:
            print("RESPONSE:", result["response"])
        print("-----------------------------------\n")
