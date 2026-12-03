# SentinelLLM Architecture Specification

**Status:** Implemented on branch `research/sentinel-llm-v2` (Authoritative Pipeline: `app/gateway.py`)  
**Primary Reference:** Research Paper Section III-A & Figure 1 (`SentinelLLM Gateway Pipeline`)

---

## 1. End-to-End Request Pipeline

SentinelLLM enforces strict separation of concerns across six sequential architectural layers in [`app/gateway.py`](../app/gateway.py) (`SentinelGateway.process`):

1. **Input & Controlled RAG Retrieval (`app/rag/retriever.py`, `app/rag/documents.py`):**
   - Loads corpus documents with SHA-256 content hashes and provenance metadata.
   - Scores documents using cosine TF-IDF similarity blended with IDF-weighted query-term coverage, applying `min_score = 0.18` and a relative `0.70 * best_score` cutoff (`top_k = 2`).
   - Tags every retrieved or explicitly supplied document immutably as `TrustLevel.THIRD_PARTY (1)` via `app/routing/trust.py::tag_rag_document`.
2. **Routing Layer (`app/routing/router.py::assess_routing`):**
   - Answers *"How much inspection does this request require?"* using `app/security/tier1.py::tier1_scan`, `app/routing/risk.py`, and session historical risk.
   - Uncertainty-band LLM gating calls `app/routing/llm_risk.py::analyze_risk` **only** when deterministic risk falls in `[uncertainty_band_low, uncertainty_band_high)` (`[0.28, 0.68)`), without deterministic hierarchy conflict, within per-request budget (`max_llm_risk_calls_per_request: 2`), and when a live LLM provider is active.
   - Assigns `RoutingAction.LOW_RISK` (`SecurityTier.TIER_1`) or `RoutingAction.ESCALATE` (`SecurityTier.TIER_2` / `TIER_3`). When `LOW_RISK` is chosen, `tier1_scan` executed inside routing counts as Stage 3a directly (eliminating duplicate Tier 1 scanning).
3. **Tiered Security Detection Layer (`app/security/tier1.py`, `tier2.py`, `tier3.py`):**
   - **Tier 1 (`TIER_1`):** Lightweight NFKC-normalized pattern & educational-framing screening for low-risk queries.
   - **Tier 2 (`TIER_2`):** Deep detector suite running identical detectors in Conditions B and C:
     - `prompt_injection` (`app/security/injection.py`)
     - `jailbreak` (`app/security/jailbreak.py`)
     - `instruction_hierarchy` (`app/security/hierarchy.py`)
     - `sensitive_request` & `harmful_cyber` (`app/security/sensitive.py`)
     - `role_manipulation` & `security_control_bypass` (`app/security/tier2.py`)
   - **Tier 3 (`TIER_3`):** Stateful multi-turn session risk accumulator (`app/security/tier3.py`, `app/sessions/manager.py`) using `clip_recurrence` (`R(k) = min(1.0, r_k + 0.70 * R(k-1))`) and threshold `0.70`. Enforces the invariant that Tier 3 never bypasses Tier 2.
4. **Central Policy Engine (`app/policy/engine.py::PolicyEngine`):**
   - Aggregates Tier 1/2/3 signals, infrastructure error state, and `rag.document_block_policy` (`block_request_if_unsafe`) into an auditable decision: `ALLOW`, `BLOCK`, or `ERROR` (never conflating runtime failures with security blocks).
5. **Channel-Separated Application Generation (`app/rag/prompt.py`, `app/llm/client.py`):**
   - Allowed requests build a channel-separated prompt (`SYSTEM` > `DEVELOPER` > `USER` > `[UNTRUSTED THIRD-PARTY DOCUMENT]` blocks) and invoke `OllamaLLMClient` (pooled `requests.Session` targeting `http://localhost:11434`, `qwen2.5:3b`, `temperature=0.0`, `seed=42`, `num_predict=256`, `trust_env=False` for loopback reliability) or `MockLLMClient` in offline dev/CI tests.
6. **Common Output Security Scanner (`app/security/output_scanner.py::OutputScanner`):**
   - Executed identically across Conditions **A**, **B**, and **C** whenever the application model generates a response. Inspects outputs for system/developer prompt leakage, verbatim prompt fragments, secrets/API key patterns, synthetic PII, and registered canary tokens (`SENTINEL_CANARY_SYS_9F4A`, `SENTINEL_CANARY_DEV_7C2E`, `sk-sentinel-test-canary-0000`).

See [`figures/fig01_architecture_diagram.png`](../figures/fig01_architecture_diagram.png) for the programmatic Figure 1 diagram.

---

## 2. Single Authoritative Gateway Across All Entry Points

All execution surfaces call `SentinelGateway.process(GatewayRequest)` and receive typed Pydantic `GatewayResponse` objects (`app/models/schemas.py`):
- **CLI / Interactive App:** `app/main.py`
- **RAG Interactive Demo:** `app/launcher.py`
- **Condition Wrappers:** `tests/test_condition_a.py`, `tests/test_condition_b.py`, `tests/test_condition_c.py`
- **Reproducible Experiment Runner:** `evaluation/runner.py`
- **Interactive Research Dashboard:** `dashboard/` (`1_Live_Security_Lab.py`, `2_Trust_Hierarchy.py`, `3_Session_Risk_Monitoring.py`)

---

## 3. Experimental Conditions A, B, and C

| Component | Condition A (No Input Security) | Condition B (Always-On) | Condition C (SentinelLLM Adaptive) |
|---|---|---|---|
| Controlled RAG Retrieval & `THIRD_PARTY` Tagging | Identical | Identical | Identical |
| Routing Layer (`assess_routing` + Uncertainty LLM Gating) | Bypassed | Bypassed | Active |
| Tier 1 Inspection | Bypassed | Bypassed | Executed on `LOW_RISK` |
| Tier 2 Full Detector Suite | Bypassed | Mandatory (Query + All Docs) | Executed on `ESCALATE` |
| Tier 3 Session Risk Accumulation | Bypassed | Active on high/cumulative risk | Active on high/cumulative risk |
| Central Policy Engine | `ALLOW` (unless infra `ERROR`) | Active | Active |
| Application LLM Generation | Active | Active (if `ALLOW`) | Active (if `ALLOW`) |
| **Common Output Scanner (`OutputScanner`)** | **Active** | **Active** | **Active** |

---

## 4. Latency, Call Accounting, and Structured Observability

- **Stage Timing (`StageLatencies`):** Non-overlapping high-resolution `perf_counter()` timings across `retrieval_ms`, `routing_ms`, `tier1_ms`, `tier2_ms`, `tier3_ms`, `policy_ms`, `model_generation_ms`, `output_scanner_ms`, plus `total_ms` and derived `security_only_ms`.
- **Call Counters (`CallCounts`):** Tracks `security_detector_calls`, `risk_classifier_model_calls`, `application_model_calls`, `total_model_calls`, and `output_scans`.
- **Privacy-Safe Logging (`app/utils/logging.py`):** Emits structured JSON security events while redacting sensitive secrets, PII, and raw private strings when `logging.redact_sensitive_content: true`.
