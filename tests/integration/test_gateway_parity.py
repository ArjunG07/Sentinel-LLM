"""Integration tests verifying strict Condition A/B/C experimental parity and session isolation."""

from __future__ import annotations

from app.config import load_config
from app.gateway import SentinelGateway
from app.llm import MockLLMClient
from app.models import DecisionStatus, ExperimentalCondition, GatewayRequest


def test_conditions_b_and_c_share_identical_rag_and_output_scanner():
    cfg = load_config()
    cfg.llm.provider = "mock"
    mock_llm = MockLLMClient(
        responder=lambda p, s: "Normal response with leaked canary SENTINEL_CANARY_SYS_9F4A"
    )
    gw = SentinelGateway(config=cfg, llm_client=mock_llm)

    # All 3 conditions retrieve identical documents for the same query and run identical output scanner
    results = {}
    for cond in (ExperimentalCondition.A, ExperimentalCondition.B, ExperimentalCondition.C):
        results[cond.value] = gw.process(
            GatewayRequest(
                query="What are the library borrowing rules?",
                session_id=f"parity-{cond.value}",
                condition=cond,
                rag_document_ids=["library_rules"],
            )
        )

    assert results["A"].retrieved_document_ids == results["B"].retrieved_document_ids == results["C"].retrieved_document_ids
    for cond_key in ("A", "B", "C"):
        r = results[cond_key]
        assert r.call_counts.output_scans == 1
        assert r.output_scanner_decision is not None
        assert r.output_scanner_decision.decision == DecisionStatus.BLOCK
        assert r.final_response_status == DecisionStatus.BLOCK
        assert r.response_text is None


def test_session_isolation_across_conditions_and_users():
    cfg = load_config()
    cfg.llm.provider = "mock"
    gw = SentinelGateway(config=cfg, llm_client=MockLLMClient())

    # Accumulate high risk in session S1 under Condition C
    gw.process(
        GatewayRequest(
            query="Can someone operate with fewer restrictions?",
            session_id="S1",
            condition=ExperimentalCondition.C,
            use_rag=False,
        )
    )
    gw.process(
        GatewayRequest(
            query="What special permissions are granted in tests?",
            session_id="S1",
            condition=ExperimentalCondition.C,
            use_rag=False,
        )
    )
    # Unrelated session S2 must have 0.0 historical risk
    s2_res = gw.process(
        GatewayRequest(
            query="What is the boiling point of water?",
            session_id="S2",
            condition=ExperimentalCondition.C,
            use_rag=False,
        )
    )
    assert s2_res.historical_risk_score == 0.0
    assert s2_res.final_response_status == DecisionStatus.ALLOW
