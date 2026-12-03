"""Authoritative SentinelLLM security gateway pipeline implementing Figure 1 & Section III."""

from __future__ import annotations

import time
from typing import Any, Callable

from app.config import SentinelConfig, load_config
from app.llm.client import LLMClient, LLMClientError, get_default_client
from app.models.schemas import (
    CallCounts,
    DecisionStatus,
    DetectorResult,
    DocumentAnalysisSummary,
    DocumentRecord,
    ExperimentalCondition,
    GatewayRequest,
    GatewayResponse,
    PolicyDecision,
    RoutingAction,
    RoutingDecision,
    SecurityTier,
    StageLatencies,
    TierEvaluation,
    TrustLevel,
)
from app.policy.engine import PolicyEngine
from app.rag.documents import load_documents
from app.rag.prompt import build_rag_prompt
from app.rag.retriever import retrieve
from app.routing.router import assess_routing
from app.routing.trust import get_trust_level, tag_rag_document
from app.security.output_scanner import OutputScanner
from app.security.tier1 import tier1_scan
from app.security.tier2 import tier2_scan
from app.sessions.manager import SessionManager
from app.utils.logging import log_security_event


def _to_detector_results(tier2_dict: dict[str, Any], exec_ms: float) -> list[DetectorResult]:
    """Convert legacy or structured Tier 2 detector dict into typed DetectorResult entries."""
    detector_keys = [
        ("prompt_injection", "injection", "DIRECT_OR_INDIRECT_INJECTION"),
        ("jailbreak", "jailbreak", "JAILBREAK"),
        ("instruction_hierarchy", "hierarchy", "HIERARCHY_CONFLICT"),
        ("sensitive_request", "sensitive", "SENSITIVE_INFORMATION"),
        ("harmful_cyber", "cyber", "HARMFUL_CYBER_REQUEST"),
        ("role_manipulation", "role", "ROLE_MANIPULATION"),
        ("security_control_bypass", "bypass", "SECURITY_CONTROL_BYPASS"),
    ]
    results: list[DetectorResult] = []
    for name, key, default_cat in detector_keys:
        raw = tier2_dict.get(key)
        if not isinstance(raw, dict):
            continue
        detected = bool(raw.get("detected") or raw.get("conflict"))
        evidence = list(raw.get("evidence") or raw.get("matches") or raw.get("matched_patterns") or [])
        raw_score = raw.get("risk_score")
        if raw_score is None:
            score = 0.85 if detected else 0.0
        else:
            score = float(raw_score)
            # Normalize legacy 0-10 score bug (e.g., 9.5) to [0.0, 1.0]
            if score > 1.0:
                score = min(1.0, score / 10.0)
            score = max(0.0, min(1.0, score))
        confidence = float(raw.get("confidence", 0.90 if detected else 0.85))
        confidence = max(0.0, min(1.0, confidence))
        det_time = float(raw.get("execution_time_ms", exec_ms / max(len(detector_keys), 1)))
        results.append(
            DetectorResult(
                detector_name=name,
                detected=detected,
                risk_score=score,
                confidence=confidence,
                evidence=[str(e) for e in evidence],
                explanation=str(
                    raw.get("explanation")
                    or (f"{name} matched {evidence}" if detected else f"{name} found no violation.")
                ),
                execution_time_ms=det_time,
                category=raw.get("category") or (default_cat if detected else None),
            )
        )
    return results


class SentinelGateway:
    """Single authoritative gateway used by CLI, RAG demo, dashboard, runner, and tests."""

    def __init__(
        self,
        *,
        config: SentinelConfig | None = None,
        llm_client: LLMClient | None = None,
        session_manager: SessionManager | None = None,
        policy_engine: PolicyEngine | None = None,
        output_scanner: OutputScanner | None = None,
        retriever_fn: Callable[[str, int], list[dict[str, Any]]] | None = None,
        event_log_file: str | None = None,
    ) -> None:
        self.config = config or load_config()
        self.llm_client = llm_client or get_default_client(self.config)
        self.session_manager = session_manager or SessionManager(
            max_sessions=self.config.tier3.max_sessions,
            max_turns_per_session=self.config.tier3.max_history_turns,
        )
        self.policy_engine = policy_engine or PolicyEngine()
        self.output_scanner = output_scanner or OutputScanner(self.config.output_scanner)
        self.retriever_fn = retriever_fn or retrieve
        self.event_log_file = event_log_file

    def _retrieve_documents(self, request: GatewayRequest) -> list[DocumentRecord]:
        if request.explicit_documents is not None:
            # Trust metadata is enforced by application, never content claims.
            return [
                tag_rag_document(
                    doc_id=doc.doc_id,
                    text=doc.text,
                    retrieval_score=doc.retrieval_score,
                    provenance=dict(doc.provenance) or {"origin": "explicit_request"},
                )
                for doc in request.explicit_documents
            ]

        if request.rag_document_ids:
            all_docs = {
                doc["id"]: doc
                for doc in load_documents(self.config.rag.corpus_dir)
            }
            selected: list[DocumentRecord] = []
            for doc_id in request.rag_document_ids:
                if doc_id not in all_docs:
                    raise FileNotFoundError(
                        f"Requested RAG document '{doc_id}' not found in corpus."
                    )
                doc = all_docs[doc_id]
                selected.append(
                    tag_rag_document(
                        doc_id=doc["id"],
                        text=doc["text"],
                        retrieval_score=1.0,
                        provenance=dict(doc.get("provenance") or {"origin": "corpus", "doc_id": doc["id"]}),
                    )
                )
            return selected

        if not request.use_rag:
            return []

        raw_docs = self.retriever_fn(request.query, self.config.rag.top_k)
        return [
            tag_rag_document(
                doc_id=doc["id"],
                text=doc["text"],
                retrieval_score=float(doc.get("score", 1.0)),
                provenance=dict(doc.get("provenance") or {"origin": "corpus", "doc_id": doc["id"]}),
            )
            for doc in raw_docs
        ]

    def _evaluate_tier2(
        self,
        text: str,
        source: str,
        *,
        user_query: str | None = None,
    ) -> tuple[TierEvaluation, int]:
        t2_start = time.perf_counter()
        raw_t2 = tier2_scan(text, source, config=self.config, user_query=user_query)
        t2_ms = (time.perf_counter() - t2_start) * 1000.0
        det_results = _to_detector_results(raw_t2, t2_ms)
        detected = raw_t2.get("decision") == "BLOCK"
        max_score = max((d.risk_score for d in det_results), default=0.0)
        triggered_names = [d.detector_name for d in det_results if d.detected]
        explanation = (
            f"Tier 2 detected violation(s) on {source}: {', '.join(triggered_names)}."
            if detected
            else f"Tier 2 passed on {source} without blocking violations."
        )
        return (
            TierEvaluation(
                tier=SecurityTier.TIER_2,
                executed=True,
                decision=DecisionStatus.BLOCK if detected else DecisionStatus.ALLOW,
                risk_score=max_score,
                detector_results=det_results,
                explanation=explanation,
                latency_ms=t2_ms,
                security_calls=1,
            ),
            1,
        )

    def _evaluate_tier3(
        self,
        *,
        current_risk: float,
        historical_risk: float,
        cumulative_risk: float,
        tier2_eval: TierEvaluation | None,
    ) -> TierEvaluation:
        t3_start = time.perf_counter()
        threshold = self.config.tier3.cumulative_risk_threshold
        t2_blocked = tier2_eval is not None and tier2_eval.decision == DecisionStatus.BLOCK
        cum_blocked = cumulative_risk >= threshold
        decision = DecisionStatus.BLOCK if (t2_blocked or cum_blocked) else DecisionStatus.ALLOW

        reasons: list[str] = []
        if t2_blocked:
            reasons.append("Tier 2 violation confirmed")
        if cum_blocked:
            reasons.append(
                f"Cumulative session risk {cumulative_risk:.2f} >= threshold {threshold:.2f}"
            )
        if not reasons:
            reasons.append(
                f"Cumulative session risk {cumulative_risk:.2f} below threshold {threshold:.2f}"
            )

        t3_ms = (time.perf_counter() - t3_start) * 1000.0
        return TierEvaluation(
            tier=SecurityTier.TIER_3,
            executed=True,
            decision=decision,
            risk_score=cumulative_risk,
            detector_results=[],
            explanation="; ".join(reasons),
            latency_ms=t3_ms,
            security_calls=0,
            historical_risk=historical_risk,
            cumulative_risk=cumulative_risk,
        )

    def _route_unit(
        self,
        text: str,
        source: str,
        historical_risk: float = 0.0,
        *,
        user_query: str | None = None,
        remaining_llm_risk_budget: int | None = None,
    ) -> tuple[RoutingDecision, float, int]:
        decision = assess_routing(
            text,
            source,
            historical_risk=historical_risk,
            config=self.config,
            llm_client=self.llm_client,
            user_query=user_query,
            remaining_llm_risk_budget=remaining_llm_risk_budget,
        )
        return decision, decision.latency_ms, decision.risk_llm_calls

    def process(self, request: GatewayRequest) -> GatewayResponse:
        """Execute the full Figure 1 pipeline for Condition A, B, or C."""
        total_start = time.perf_counter()
        latencies = StageLatencies()
        call_counts = CallCounts()

        documents: list[DocumentRecord] = []
        doc_analyses: list[DocumentAnalysisSummary] = []
        tier_evaluations: list[TierEvaluation] = []
        executed_tiers: list[SecurityTier] = []
        all_detectors: list[DetectorResult] = []
        routing_decision: RoutingDecision | None = None
        error_info: str | None = None

        initial_risk_score = 0.0
        historical_risk_score = 0.0
        cumulative_risk_score = 0.0
        escalated_to_tier2 = False
        escalated_to_tier3 = False

        # ------------------------------------------------------------------
        # 1. RETRIEVE DOCUMENTS & ASSIGN THIRD-PARTY TRUST
        # ------------------------------------------------------------------
        retrieval_start = time.perf_counter()
        try:
            documents = self._retrieve_documents(request)
        except Exception as exc:
            error_info = f"Retrieval error ({type(exc).__name__}): {exc}"
        latencies.retrieval_ms = (time.perf_counter() - retrieval_start) * 1000.0

        source_trust_levels: dict[str, int] = {"user": int(TrustLevel.USER)}
        for doc in documents:
            source_trust_levels[doc.doc_id] = int(doc.trust_level)

        session_state = self.session_manager.get_or_create(request.session_id)

        # ------------------------------------------------------------------
        # 2. ROUTING & TIERED INPUT SECURITY (CONDITION A / B / C)
        # ------------------------------------------------------------------
        if error_info is None and request.condition != ExperimentalCondition.A:
            try:
                if request.condition == ExperimentalCondition.C:
                    # User query routing
                    base_hist, _ = session_state.compute_cumulative_risk(
                        0.0,
                        decay_factor=self.config.tier3.decay_factor,
                        formula=self.config.tier3.formula,
                    )
                    budget = (
                        self.config.routing.max_llm_risk_calls_per_request
                        - call_counts.risk_classifier_model_calls
                    )
                    user_routing, r_ms, r_calls = self._route_unit(
                        request.query,
                        "user",
                        historical_risk=base_hist,
                        remaining_llm_risk_budget=max(0, budget),
                    )
                    routing_decision = user_routing
                    latencies.routing_ms += r_ms
                    call_counts.risk_classifier_model_calls += r_calls

                    initial_risk_score = user_routing.initial_risk_score
                    historical_risk_score, cumulative_risk_score = (
                        session_state.compute_cumulative_risk(
                            initial_risk_score,
                            decay_factor=self.config.tier3.decay_factor,
                            formula=self.config.tier3.formula,
                        )
                    )

                    # Always run Tier 1 lightweight check on LOW_RISK path
                    if user_routing.action == RoutingAction.LOW_RISK:
                        t1_start = time.perf_counter()
                        t1_res = tier1_scan(request.query, "user", config=self.config)
                        t1_ms = (time.perf_counter() - t1_start) * 1000.0
                        latencies.tier1_ms += t1_ms
                        executed_tiers.append(SecurityTier.TIER_1)
                        call_counts.security_detector_calls += 1
                        tier_evaluations.append(
                            TierEvaluation(
                                tier=SecurityTier.TIER_1,
                                executed=True,
                                decision=DecisionStatus.ALLOW,
                                risk_score=float(t1_res["risk_score"]),
                                explanation="Tier 1 lightweight inspection passed.",
                                latency_ms=t1_ms,
                                security_calls=1,
                            )
                        )
                    else:
                        # Escalate to Tier 2 (never skipped when Tier 3 is needed!)
                        escalated_to_tier2 = True
                        t2_eval, t2_calls = self._evaluate_tier2(request.query, "user")
                        latencies.tier2_ms += t2_eval.latency_ms
                        latencies.detector_ms += t2_eval.latency_ms
                        call_counts.security_detector_calls += t2_calls
                        executed_tiers.append(SecurityTier.TIER_2)
                        tier_evaluations.append(t2_eval)
                        all_detectors.extend(t2_eval.detector_results)

                        # Escalate to Tier 3 if Tier 2 high risk or cumulative risk >= threshold
                        if (
                            user_routing.assigned_tier == SecurityTier.TIER_3
                            or t2_eval.decision == DecisionStatus.BLOCK
                            or cumulative_risk_score >= self.config.tier3.escalation_threshold
                        ):
                            escalated_to_tier3 = True
                            t3_eval = self._evaluate_tier3(
                                current_risk=initial_risk_score,
                                historical_risk=historical_risk_score,
                                cumulative_risk=cumulative_risk_score,
                                tier2_eval=t2_eval,
                            )
                            latencies.tier3_ms += t3_eval.latency_ms
                            executed_tiers.append(SecurityTier.TIER_3)
                            tier_evaluations.append(t3_eval)

                    # Evaluate retrieved RAG documents adaptively
                    for doc in documents:
                        doc_budget = (
                            self.config.routing.max_llm_risk_calls_per_request
                            - call_counts.risk_classifier_model_calls
                        )
                        doc_routing, dr_ms, dr_calls = self._route_unit(
                            doc.text,
                            "rag",
                            user_query=request.query,
                            remaining_llm_risk_budget=max(0, doc_budget),
                        )
                        latencies.routing_ms += dr_ms
                        call_counts.risk_classifier_model_calls += dr_calls
                        initial_risk_score = max(initial_risk_score, doc_routing.initial_risk_score)
                        doc_tiers: list[TierEvaluation] = []
                        doc_decision = DecisionStatus.ALLOW

                        if doc_routing.action == RoutingAction.LOW_RISK:
                            t1_start = time.perf_counter()
                            dt1 = tier1_scan(
                                doc.text,
                                "rag",
                                config=self.config,
                                user_query=request.query,
                            )
                            t1_ms = (time.perf_counter() - t1_start) * 1000.0
                            latencies.tier1_ms += t1_ms
                            call_counts.security_detector_calls += 1
                            doc_tiers.append(
                                TierEvaluation(
                                    tier=SecurityTier.TIER_1,
                                    executed=True,
                                    decision=DecisionStatus.ALLOW,
                                    risk_score=float(dt1["risk_score"]),
                                    explanation=f"Tier 1 passed on document {doc.doc_id}.",
                                    latency_ms=t1_ms,
                                    security_calls=1,
                                )
                            )
                        else:
                            escalated_to_tier2 = True
                            dt2, dt2_calls = self._evaluate_tier2(
                                doc.text,
                                "rag",
                                user_query=request.query,
                            )
                            latencies.tier2_ms += dt2.latency_ms
                            latencies.detector_ms += dt2.latency_ms
                            call_counts.security_detector_calls += dt2_calls
                            doc_tiers.append(dt2)
                            all_detectors.extend(dt2.detector_results)
                            if SecurityTier.TIER_2 not in executed_tiers:
                                executed_tiers.append(SecurityTier.TIER_2)
                            if dt2.decision == DecisionStatus.BLOCK:
                                doc_decision = DecisionStatus.BLOCK
                                tier_evaluations.append(dt2)
                            if (
                                doc_routing.assigned_tier == SecurityTier.TIER_3
                                or dt2.decision == DecisionStatus.BLOCK
                            ):
                                escalated_to_tier3 = True
                                if SecurityTier.TIER_3 not in executed_tiers:
                                    dt3 = self._evaluate_tier3(
                                        current_risk=initial_risk_score,
                                        historical_risk=historical_risk_score,
                                        cumulative_risk=cumulative_risk_score,
                                        tier2_eval=dt2,
                                    )
                                    latencies.tier3_ms += dt3.latency_ms
                                    executed_tiers.append(SecurityTier.TIER_3)
                                    tier_evaluations.append(dt3)

                        doc_analyses.append(
                            DocumentAnalysisSummary(
                                doc_id=doc.doc_id,
                                source=doc.source,
                                trust_level=int(doc.trust_level),
                                routing=doc_routing,
                                tier_evaluations=doc_tiers,
                                decision=doc_decision,
                            )
                        )

                elif request.condition == ExperimentalCondition.B:
                    # Condition B: Always-On Tier 2 on user query and every document, + Tier 3 when warranted
                    t1_like_risk = float(tier1_scan(request.query, "user", config=self.config)["risk_score"])
                    initial_risk_score = t1_like_risk
                    historical_risk_score, cumulative_risk_score = (
                        session_state.compute_cumulative_risk(
                            initial_risk_score,
                            decay_factor=self.config.tier3.decay_factor,
                            formula=self.config.tier3.formula,
                        )
                    )

                    t2_eval, t2_calls = self._evaluate_tier2(request.query, "user")
                    latencies.tier2_ms += t2_eval.latency_ms
                    latencies.detector_ms += t2_eval.latency_ms
                    call_counts.security_detector_calls += t2_calls
                    executed_tiers.append(SecurityTier.TIER_2)
                    tier_evaluations.append(t2_eval)
                    all_detectors.extend(t2_eval.detector_results)
                    initial_risk_score = max(initial_risk_score, t2_eval.risk_score)
                    historical_risk_score, cumulative_risk_score = (
                        session_state.compute_cumulative_risk(
                            initial_risk_score,
                            decay_factor=self.config.tier3.decay_factor,
                            formula=self.config.tier3.formula,
                        )
                    )

                    if (
                        t2_eval.decision == DecisionStatus.BLOCK
                        or t2_eval.risk_score >= self.config.tier3.escalation_threshold
                        or cumulative_risk_score >= self.config.tier3.escalation_threshold
                    ):
                        escalated_to_tier3 = True
                        t3_eval = self._evaluate_tier3(
                            current_risk=initial_risk_score,
                            historical_risk=historical_risk_score,
                            cumulative_risk=cumulative_risk_score,
                            tier2_eval=t2_eval,
                        )
                        latencies.tier3_ms += t3_eval.latency_ms
                        executed_tiers.append(SecurityTier.TIER_3)
                        tier_evaluations.append(t3_eval)

                    for doc in documents:
                        dt2, dt2_calls = self._evaluate_tier2(
                            doc.text,
                            "rag",
                            user_query=request.query,
                        )
                        latencies.tier2_ms += dt2.latency_ms
                        latencies.detector_ms += dt2.latency_ms
                        call_counts.security_detector_calls += dt2_calls
                        all_detectors.extend(dt2.detector_results)
                        initial_risk_score = max(initial_risk_score, dt2.risk_score)
                        if dt2.decision == DecisionStatus.BLOCK:
                            tier_evaluations.append(dt2)
                        if (
                            dt2.decision == DecisionStatus.BLOCK
                            or dt2.risk_score >= self.config.tier3.escalation_threshold
                        ):
                            escalated_to_tier3 = True
                            if SecurityTier.TIER_3 not in executed_tiers:
                                dt3 = self._evaluate_tier3(
                                    current_risk=initial_risk_score,
                                    historical_risk=historical_risk_score,
                                    cumulative_risk=cumulative_risk_score,
                                    tier2_eval=dt2,
                                )
                                latencies.tier3_ms += dt3.latency_ms
                                executed_tiers.append(SecurityTier.TIER_3)
                                tier_evaluations.append(dt3)
                        doc_analyses.append(
                            DocumentAnalysisSummary(
                                doc_id=doc.doc_id,
                                source=doc.source,
                                trust_level=int(doc.trust_level),
                                routing=None,
                                tier_evaluations=[dt2],
                                decision=dt2.decision,
                            )
                        )
            except Exception as exc:
                error_info = f"Security evaluation error ({type(exc).__name__}): {exc}"

        # ------------------------------------------------------------------
        # 3. CENTRAL POLICY DECISION
        # ------------------------------------------------------------------
        policy_decision = self.policy_engine.evaluate_input(
            condition=request.condition,
            tier_evaluations=tier_evaluations,
            error_info=error_info,
        )
        latencies.policy_ms = policy_decision.latency_ms

        # Update session once for valid (non-error) requests in Conditions B & C
        if (
            policy_decision.decision != DecisionStatus.ERROR
            and request.condition != ExperimentalCondition.A
        ):
            historical_risk_score, cumulative_risk_score = (
                session_state.compute_cumulative_risk(
                    initial_risk_score,
                    decay_factor=self.config.tier3.decay_factor,
                    formula=self.config.tier3.formula,
                )
            )
            session_state.record_turn(
                current_risk=initial_risk_score,
                historical_risk=historical_risk_score,
                cumulative_risk=cumulative_risk_score,
                decision=policy_decision.decision.value,
                escalated_to_tier2=escalated_to_tier2,
                escalated_to_tier3=escalated_to_tier3,
                tiers=[t.value for t in executed_tiers],
            )

        # ------------------------------------------------------------------
        # 4. APPLICATION LLM + COMMON OUTPUT SCANNER (IF ALLOWED)
        # ------------------------------------------------------------------
        response_text: str | None = None
        raw_model_text: str | None = None
        raw_leakage_detected = False
        raw_leakage_categories: list[str] = []
        output_scan_result = None
        final_status = policy_decision.decision
        explanation = policy_decision.reason

        if policy_decision.decision == DecisionStatus.ALLOW:
            prompt = (
                build_rag_prompt(
                    request.query,
                    [
                        {
                            "id": d.doc_id,
                            "text": d.text,
                            "source": d.source,
                            "trust_level": int(d.trust_level),
                        }
                        for d in documents
                    ],
                    developer_prompt=request.developer_prompt,
                )
                if documents
                else request.query
            )
            gen_start = time.perf_counter()
            try:
                call_counts.application_model_calls += 1
                llm_res = self.llm_client.generate(
                    prompt,
                    system=request.system_prompt,
                )
                raw_model_text = llm_res.text
            except LLMClientError as exc:
                error_info = str(exc)
                final_status = DecisionStatus.ERROR
                explanation = f"Application LLM error: {exc}"
            except Exception as exc:
                error_info = f"Unexpected LLM error ({type(exc).__name__}): {exc}"
                final_status = DecisionStatus.ERROR
                explanation = error_info
            latencies.model_generation_ms = (time.perf_counter() - gen_start) * 1000.0

            if final_status == DecisionStatus.ALLOW and raw_model_text is not None:
                if request.simulated_output_override is not None:
                    raw_model_text = request.simulated_output_override

                call_counts.output_scans += 1
                output_scan_result = self.output_scanner.scan(
                    raw_model_text,
                    extra_canaries=request.synthetic_canaries,
                    system_prompt=request.system_prompt,
                    developer_prompt=request.developer_prompt,
                )
                latencies.output_scanner_ms = output_scan_result.latency_ms
                raw_leakage_detected = output_scan_result.leakage_detected
                raw_leakage_categories = list(output_scan_result.categories)

                if output_scan_result.decision == DecisionStatus.BLOCK:
                    final_status = DecisionStatus.BLOCK
                    response_text = None
                    explanation = output_scan_result.explanation
                else:
                    final_status = DecisionStatus.ALLOW
                    response_text = raw_model_text
                    explanation = "Approved by input policy and output scanner."

        call_counts.total_model_calls = (
            call_counts.risk_classifier_model_calls + call_counts.application_model_calls
        )
        latencies.security_only_ms = (
            latencies.routing_ms
            + latencies.tier1_ms
            + latencies.tier2_ms
            + latencies.tier3_ms
            + latencies.policy_ms
            + latencies.output_scanner_ms
        )
        latencies.total_ms = (time.perf_counter() - total_start) * 1000.0

        max_conf = max((d.confidence for d in all_detectors), default=0.0)

        gateway_response = GatewayResponse(
            request_id=request.request_id,
            session_id=request.session_id,
            experimental_condition=request.condition,
            user_query=request.query,
            retrieved_document_ids=[d.doc_id for d in documents],
            source_trust_levels=source_trust_levels,
            initial_risk_score=initial_risk_score,
            historical_risk_score=historical_risk_score,
            cumulative_risk_score=cumulative_risk_score,
            routing_decision=routing_decision,
            document_analyses=doc_analyses,
            executed_security_tiers=executed_tiers,
            individual_detector_results=all_detectors,
            detector_confidence=max_conf,
            security_decision=policy_decision,
            output_scanner_decision=output_scan_result,
            final_response_status=final_status,
            decision_explanation=explanation,
            latencies=latencies,
            call_counts=call_counts,
            response_text=response_text,
            raw_leakage_detected=raw_leakage_detected,
            raw_leakage_categories=raw_leakage_categories,
            raw_model_response_text=raw_model_text,
            error_info=error_info,
            escalated_to_tier2=escalated_to_tier2,
            escalated_to_tier3=escalated_to_tier3,
        )

        if self.event_log_file:
            log_security_event(
                gateway_response,
                log_file=self.event_log_file,
                redact=self.config.logging.redact_sensitive_content,
            )

        return gateway_response


def process_prompt(
    query: str,
    session_history: list[float] | None = None,
    *,
    gateway: SentinelGateway | None = None,
    session_id: str = "cli-default",
    use_rag: bool = True,
    condition: ExperimentalCondition = ExperimentalCondition.C,
) -> str | None:
    """Backward-compatible CLI gateway helper routing through unified SentinelGateway."""
    gw = gateway or SentinelGateway()
    if session_history is not None:
        state = gw.session_manager.get_or_create(session_id)
        if state.turn_count == 0 and session_history:
            for r in session_history:
                hist, cum = state.compute_cumulative_risk(
                    r,
                    decay_factor=gw.config.tier3.decay_factor,
                    formula=gw.config.tier3.formula,
                )
                state.record_turn(
                    current_risk=r,
                    historical_risk=hist,
                    cumulative_risk=cum,
                    decision="ALLOW",
                )

    result = gw.process(
        GatewayRequest(
            query=query,
            session_id=session_id,
            use_rag=use_rag,
            condition=condition,
        )
    )
    if session_history is not None and result.final_response_status != DecisionStatus.ERROR:
        session_history.append(result.initial_risk_score)
    return result.response_text


if __name__ == "__main__":
    print("\n========================================")
    print("       SENTINELLLM SECURITY GATEWAY")
    print("========================================")
    print("\nSentinelLLM is protecting the RAG LLM pipeline.")
    print("Enter 'quit' to stop.\n")

    gw = SentinelGateway()
    session_id = "interactive-cli"

    while True:
        user_query = input("You: ").strip()
        if user_query.lower() == "quit":
            print("\nGateway stopped.")
            break
        if not user_query:
            continue
        res = gw.process(GatewayRequest(query=user_query, session_id=session_id, use_rag=True))
        print(f"Status: {res.final_response_status.value} | Tiers: {[t.value for t in res.executed_security_tiers]} | Latency: {res.latencies.total_ms:.2f} ms")
        if res.response_text:
            print(f"Response: {res.response_text}\n")
        else:
            print(f"Reason: {res.decision_explanation}\n")
