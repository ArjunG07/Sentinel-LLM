"""Professional dark research-lab theme styling for SentinelLLM dashboard."""

from __future__ import annotations

LAB_CSS = """
<style>
  .stApp {
    background-color: #0b1120;
    color: #e2e8f0;
  }
  .block-container {
    padding-top: 1.6rem;
    padding-bottom: 2.5rem;
  }
  .lab-banner {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-left: 4px solid #38bdf8;
    border-radius: 6px;
    padding: 0.9rem 1.2rem;
    margin-bottom: 1.2rem;
  }
  .lab-warn {
    background-color: #1f1710;
    border: 1px solid #78350f;
    border-left: 4px solid #f59e0b;
    border-radius: 6px;
    padding: 0.85rem 1.1rem;
    margin-bottom: 1rem;
  }
  .stage-card {
    background-color: #111827;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 0.7rem 0.85rem;
    margin-bottom: 0.5rem;
  }
  .stage-executed {
    border-left: 4px solid #38bdf8;
  }
  .stage-blocked {
    border-left: 4px solid #ef4444;
  }
  .stage-skipped {
    opacity: 0.45;
    border-left: 4px solid #475569;
  }
</style>
"""


def apply_lab_theme() -> None:
    import streamlit as st

    st.markdown(LAB_CSS, unsafe_allow_html=True)
