"""Research Results Browser and Export page."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from dashboard.data_loader import discover_experiments, list_generated_figures
from dashboard.theme import apply_lab_theme

st.set_page_config(page_title="Results & Export | SentinelLLM", layout="wide")
apply_lab_theme()

st.title("Research Results, Provenance & Export")

experiments = discover_experiments()
if not experiments:
    st.info("No measured results available.")
else:
    exp_map = {f"[{e.scope.upper()} | {e.execution_mode.upper()}] {e.experiment_id}": e for e in experiments}
    sel = st.selectbox("Select Experiment", list(exp_map.keys()))
    exp = exp_map[sel]

    st.subheader("Experiment Manifest & Reproducibility Metadata")
    st.json(exp.manifest)

    raw_csv_path = exp.path / "per_case_results.csv"
    summary_json_path = exp.path / "summary_metrics.json"
    df = pd.read_csv(raw_csv_path)

    st.subheader("Exports")
    c1, c2 = st.columns(2)
    c1.download_button(
        "Download Per-Case Results (CSV)",
        data=raw_csv_path.read_bytes(),
        file_name=f"{exp.experiment_id}_per_case_results.csv",
        mime="text/csv",
    )
    c2.download_button(
        "Download Summary Metrics (JSON)",
        data=summary_json_path.read_bytes(),
        file_name=f"{exp.experiment_id}_summary_metrics.json",
        mime="application/json",
    )

    st.subheader(f"Per-Case Measurements ({len(df)} rows)")
    st.dataframe(df.head(200), use_container_width=True)

st.subheader("Generated Research Figures")
figs = list_generated_figures()
if not figs:
    st.info("No generated PNG figures found in `figures/`.")
else:
    for fig_path in figs:
        st.image(str(fig_path), caption=fig_path.name)
        st.download_button(
            f"Download {fig_path.name}",
            data=fig_path.read_bytes(),
            file_name=fig_path.name,
            mime="image/png",
            key=f"dl-{fig_path.name}",
        )
