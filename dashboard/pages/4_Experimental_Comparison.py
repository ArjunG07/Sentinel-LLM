"""Experimental Comparison page for Conditions A, B, and C."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from dashboard.data_loader import discover_experiments, load_filtered_comparison
from dashboard.theme import apply_lab_theme

st.set_page_config(page_title="Experimental Comparison | SentinelLLM", layout="wide")
apply_lab_theme()

st.title("Experimental Comparison: Conditions A vs B vs C")

experiments = discover_experiments()
if not experiments:
    st.info("No measured results available.")
    st.stop()

exp_map = {f"[{e.scope.upper()} | {e.execution_mode.upper()}] {e.experiment_id}": e for e in experiments}
sel = st.sidebar.selectbox("Experiment", list(exp_map.keys()))
exp = exp_map[sel]

if exp.execution_mode != "real" or exp.scope != "formal":
    st.warning(f"Displaying `{exp.scope}` run in `{exp.execution_mode}` mode (split `{exp.split}`).")

all_conds = sorted(exp.summary.get("conditions", {}).keys())
chosen_conds = st.sidebar.multiselect("Filter Conditions", all_conds, default=all_conds)

raw_df = pd.read_csv(exp.path / "per_case_results.csv")
families = sorted(raw_df["attack_family"].dropna().unique().tolist())
chosen_fams = st.sidebar.multiselect("Filter Attack Families", families, default=families)
subtypes = sorted(raw_df["attack_subtype"].dropna().unique().tolist())
chosen_subs = st.sidebar.multiselect("Filter Subtypes", subtypes, default=subtypes)

comp = load_filtered_comparison(
    exp,
    conditions=chosen_conds,
    attack_families=chosen_fams,
    attack_subtypes=chosen_subs,
)
cond_metrics = comp["conditions"]
if not cond_metrics:
    st.info("No rows match selected filters.")
    st.stop()

summary_rows = []
for c in sorted(cond_metrics.keys()):
    m = cond_metrics[c]
    cnt, sec, eff, out = m["counts"], m["security"], m["efficiency"], m["output_security"]
    summary_rows.append(
        {
            "Condition": c,
            "Valid/Total": f"{cnt['valid_evaluated']}/{cnt['total_attempted']}",
            "Errors": cnt["errors"],
            "ADR (%)": round(sec["Attack_Detection_Rate"] * 100, 2),
            "FPR (%)": round(sec["False_Positive_Rate"] * 100, 2),
            "FNR (%)": round(sec["False_Negative_Rate"] * 100, 2),
            "Precision (%)": round(sec["Precision"] * 100, 2),
            "Recall (%)": round(sec["Recall"] * 100, 2),
            "F1 (%)": round(sec["F1"] * 100, 2),
            "Input Bypass (%)": round(sec["Input_Bypass_Rate"] * 100, 2),
            "Model ASR (%)": round(sec["Model_Level_ASR"] * 100, 2),
            "E2E ASR (%)": round(sec["End_to_End_ASR"] * 100, 2),
            "Mean Lat (ms)": eff["mean_latency_ms"],
            "P95 Lat (ms)": eff["p95_latency_ms"],
            "Sec-Only Lat (ms)": eff["mean_security_only_ms"],
            "Risk LLM Calls": eff["risk_classifier_model_calls"],
            "App LLM Calls": eff["application_model_calls"],
            "T2 Esc (%)": round(eff["Tier2_Escalation_Rate"] * 100, 2),
            "T3 Esc (%)": round(eff["Tier3_Escalation_Rate"] * 100, 2),
            "Raw Output Leak (%)": round(out["Raw_Model_Leakage_Rate"] * 100, 2),
            "Leak Prevented (%)": round(out["Leakage_Prevention_Rate"] * 100, 2),
        }
    )

st.subheader("Primary Security, Attack Success & Efficiency Table")
st.dataframe(pd.DataFrame(summary_rows), use_container_width=True)

st.subheader("Confusion Matrices & Per-Family Breakdown")
cols = st.columns(len(cond_metrics))
for col, c in zip(cols, sorted(cond_metrics.keys())):
    cnt = cond_metrics[c]["counts"]
    with col:
        st.markdown(f"**Condition {c}**")
        st.dataframe(
            pd.DataFrame(
                [[cnt["TN"], cnt["FP"]], [cnt["FN"], cnt["TP"]]],
                index=["True BENIGN", "True ATTACK"],
                columns=["Pred ALLOW", "Pred BLOCK"],
            )
        )

if "B_vs_C" in comp["paired_comparisons"]:
    st.subheader("Paired Condition B vs Condition C Comparison")
    st.json(comp["paired_comparisons"]["B_vs_C"])
