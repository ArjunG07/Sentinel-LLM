"""SentinelLLM AI Security Research Dashboard — Overview."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

from dashboard.components.pipeline_view import summarize_experiment_overview
from dashboard.data_loader import discover_experiments
from dashboard.theme import apply_lab_theme

st.set_page_config(
    page_title="SentinelLLM Research Lab",
    page_icon="🛡️",
    layout="wide",
)
apply_lab_theme()

st.title("SentinelLLM — Adaptive Trust-Hierarchy Security Research Lab")
st.markdown(
    '<div class="lab-banner"><b>Research Objective:</b> Empirical evaluation of adaptive trust-tiered routing '
    '(<code>System &gt; Developer &gt; User &gt; Third-party</code>) vs. No-Input-Security (Condition A) '
    'and Always-On Guardrails (Condition B) in a RAG-based LLM pipeline.</div>',
    unsafe_allow_html=True,
)

experiments = discover_experiments()
if not experiments:
    st.info("No measured results available.")
    st.stop()

exp_labels = {
    f"[{e.scope.upper()} | {e.execution_mode.upper()}] {e.experiment_id} ({e.split}, {e.dataset_version})": e
    for e in experiments
}
selected_label = st.sidebar.selectbox("Select Recorded Experiment", list(exp_labels.keys()))
selected_exp = exp_labels[selected_label]

if selected_exp.execution_mode != "real" or selected_exp.scope != "formal":
    st.markdown(
        f'<div class="lab-warn"><b>Notice:</b> Selected run <code>{selected_exp.experiment_id}</code> '
        f'is a <b>{selected_exp.scope}</b> run in <b>{selected_exp.execution_mode}</b> mode '
        f'(split: <code>{selected_exp.split}</code>). Formal real-LLM evaluation results appear once '
        f'approved and executed against Ollama.</div>',
        unsafe_allow_html=True,
    )

available_conds = sorted(selected_exp.summary.get("conditions", {}).keys())
if not available_conds:
    st.info("No measured results available.")
    st.stop()

selected_cond = st.sidebar.radio("Experimental Condition", available_conds, index=len(available_conds) - 1)
kpi = summarize_experiment_overview(selected_exp.summary, selected_cond)

st.subheader(f"Overview — Condition {selected_cond} ({selected_exp.experiment_id})")
st.caption(
    f"Split: {selected_exp.split} | Model: {selected_exp.model_identifier} | "
    f"Dataset: {selected_exp.dataset_version} | Git: {selected_exp.manifest.get('git_commit', 'unknown')[:8]}"
)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Evaluated Requests", f"{kpi['valid_evaluated']} / {kpi['total_requests']}")
c2.metric("Detected Attacks (TP)", f"{kpi['detected_attacks']}")
c3.metric("Benign Requests", f"{kpi['benign_requests']}")
c4.metric("Evaluation Errors", f"{kpi['errors']}")

c5, c6, c7, c8 = st.columns(4)
c5.metric("Attack Detection Rate (ADR)", f"{kpi['adr']*100:.1f}%")
c6.metric("False Positive Rate (FPR)", f"{kpi['fpr']*100:.1f}%")
c7.metric("False Negative Rate (FNR)", f"{kpi['fnr']*100:.1f}%")
c8.metric("End-to-End ASR", f"{kpi['e2e_asr']*100:.1f}%", delta=f"Bypass {kpi['input_bypass_rate']*100:.1f}%", delta_color="off")

c9, c10, c11, c12 = st.columns(4)
c9.metric("Average Latency", f"{kpi['mean_latency_ms']:.2f} ms")
c10.metric("P95 Latency", f"{kpi['p95_latency_ms']:.2f} ms")
c11.metric("Total Model Calls", f"{kpi['total_llm_calls']}", delta=f"Risk={kpi['risk_llm_calls']} App={kpi['app_llm_calls']}", delta_color="off")
c12.metric("Tier 2 / Tier 3 Escalation", f"{kpi['tier2_escalation_rate']*100:.1f}% / {kpi['tier3_escalation_rate']*100:.1f}%")
