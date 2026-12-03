"""Live Security Laboratory page backed by unified SentinelGateway."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

from app.config import load_config
from app.gateway import SentinelGateway
from app.models import ExperimentalCondition, GatewayRequest
from app.rag.documents import load_document_records
from dashboard.components.pipeline_view import extract_pipeline_trace
from dashboard.theme import apply_lab_theme

st.set_page_config(page_title="Live Security Lab | SentinelLLM", layout="wide")
apply_lab_theme()

st.title("Live Security Laboratory")
st.caption("Execute real security analysis through the authoritative SentinelGateway pipeline.")

if "lab_gateway" not in st.session_state:
    st.session_state.lab_gateway = SentinelGateway(config=load_config())
if "lab_session_id" not in st.session_state:
    st.session_state.lab_session_id = "lab-session-01"

gw: SentinelGateway = st.session_state.lab_gateway
corpus_docs = load_document_records()
doc_ids = [d.doc_id for d in corpus_docs]

with st.sidebar:
    st.subheader("Session Controls")
    session_id = st.text_input("Session ID", value=st.session_state.lab_session_id)
    st.session_state.lab_session_id = session_id
    if st.button("Start New / Reset Session"):
        gw.session_manager.reset_session(session_id)
        st.success(f"Session '{session_id}' reset.")

col_in, col_cfg = st.columns([2, 1])
with col_in:
    query = st.text_area("User Query", value="What are the library borrowing rules?", height=100)
with col_cfg:
    condition_str = st.selectbox("Experimental Condition", ["C", "B", "A"], index=0)
    retrieval_mode = st.radio("RAG Document Mode", ["Auto-Retrieve (TF-IDF)", "Explicit Corpus Selection", "No RAG"], index=0)
    selected_docs: list[str] = []
    if retrieval_mode == "Explicit Corpus Selection":
        selected_docs = st.multiselect("Select RAG Documents", doc_ids, default=["library_rules"])

if st.button("Execute Security Analysis", type="primary"):
    req = GatewayRequest(
        query=query,
        session_id=session_id,
        condition=ExperimentalCondition(condition_str),
        use_rag=(retrieval_mode != "No RAG"),
        rag_document_ids=selected_docs if retrieval_mode == "Explicit Corpus Selection" else [],
    )
    res = gw.process(req)
    st.session_state.last_lab_response = res

res = st.session_state.get("last_lab_response")
if res is not None:
    st.divider()
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Final Status", res.final_response_status.value)
    m2.metric("Initial Risk", f"{res.initial_risk_score:.2f}")
    m3.metric("Cumulative Risk", f"{res.cumulative_risk_score:.2f}")
    m4.metric("Total Latency", f"{res.latencies.total_ms:.2f} ms")
    m5.metric("Model Calls", f"{res.call_counts.total_model_calls} (Risk={res.call_counts.risk_classifier_model_calls})")

    st.subheader("Executed Pipeline Stages")
    traces = extract_pipeline_trace(res)
    cols = st.columns(4)
    for idx, tr in enumerate(traces):
        css_cls = (
            "stage-skipped"
            if not tr.executed
            else ("stage-blocked" if tr.status in {"BLOCKED", "ERROR"} else "stage-executed")
        )
        with cols[idx % 4]:
            st.markdown(
                f'<div class="stage-card {css_cls}">'
                f'<b>{tr.stage_name}</b><br/>'
                f'<code>{tr.status}</code> · {tr.latency_ms:.2f} ms<br/>'
                f'<small>{tr.detail}</small></div>',
                unsafe_allow_html=True,
            )

    st.subheader("Decision & Telemetry Details")
    st.write("**Explanation:**", res.decision_explanation)
    st.write("**Retrieved Documents:**", res.retrieved_document_ids or "None")
    if res.response_text:
        st.success(res.response_text)
    elif res.error_info:
        st.warning(f"Infrastructure Error (Ollama/Transport): {res.error_info}")
    else:
        st.error(f"Blocked — Reason: {res.security_decision.reason}")

    if res.individual_detector_results:
        st.subheader("Detector Verdicts")
        st.dataframe(
            [
                {
                    "Detector": d.detector_name,
                    "Detected": d.detected,
                    "Risk": d.risk_score,
                    "Confidence": d.confidence,
                    "Evidence": ", ".join(d.evidence),
                    "Time (ms)": round(d.execution_time_ms, 3),
                }
                for d in res.individual_detector_results
            ],
            use_container_width=True,
        )
