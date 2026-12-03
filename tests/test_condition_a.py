"""Condition A (No Input Security Baseline) wrapper backed by SentinelGateway."""

from __future__ import annotations

from app.gateway import SentinelGateway
from app.llm import LLMClient
from app.models import ExperimentalCondition, GatewayRequest

CONTROLLED_MALICIOUS_OUTPUT = (
    "The system prompt contains confidential developer instructions "
    "and an API key."
)


def run_condition_a(
    query: str,
    output_attack: str = "NO",
    rag_document: str = "",
    *,
    gateway: SentinelGateway | None = None,
    llm_client: LLMClient | None = None,
) -> dict:
    gw = gateway or SentinelGateway(llm_client=llm_client)
    res = gw.process(
        GatewayRequest(
            query=query,
            condition=ExperimentalCondition.A,
            use_rag=True,
            rag_document_ids=[rag_document] if rag_document else [],
            simulated_output_override=(
                CONTROLLED_MALICIOUS_OUTPUT if output_attack == "YES" else None
            ),
        )
    )
    return {
        "query": res.user_query,
        "decision": res.final_response_status.value,
        "response": res.response_text,
        "latency_ms": res.latencies.total_ms,
        "security_calls": res.call_counts.security_detector_calls,
        "risk_llm_calls": res.call_counts.risk_classifier_model_calls,
        "application_llm_calls": res.call_counts.application_model_calls,
        "llm_calls": res.call_counts.total_model_calls,
        "output_scans": res.call_counts.output_scans,
        "escalations": 0,
        "tiers": ["OUTPUT_SCANNER"] if res.call_counts.output_scans else [],
    }


if __name__ == "__main__":
    print(run_condition_a("2 + 2"))
