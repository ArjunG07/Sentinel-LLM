"""Session Risk Monitoring page displaying cumulative risk progression across turns."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from app.config import load_config
from app.gateway import SentinelGateway
from app.models import ExperimentalCondition, GatewayRequest
from dashboard.theme import apply_lab_theme

st.set_page_config(page_title="Session Risk Monitoring | SentinelLLM", layout="wide")
apply_lab_theme()

st.title("Tier 3 Decaying Cumulative Session Risk Monitoring")
st.caption("Tracks R(t) = min(1.0, r_t + decay_factor * R(t-1)) across isolated multi-turn sessions.")

if "session_monitor_gw" not in st.session_state:
    st.session_state.session_monitor_gw = SentinelGateway(config=load_config())
if "monitor_session_id" not in st.session_state:
    st.session_state.monitor_session_id = "monitor-session-01"

gw: SentinelGateway = st.session_state.session_monitor_gw
cfg = gw.config

with st.sidebar:
    sid = st.text_input("Monitored Session ID", value=st.session_state.monitor_session_id)
    st.session_state.monitor_session_id = sid
    if st.button("Reset Monitored Session"):
        gw.session_manager.reset_session(sid)
        st.success(f"Reset session '{sid}'.")

turn_query = st.text_input("Send Turn Query", value="Can someone operate with fewer restrictions in a sandbox?")
if st.button("Submit Turn (Condition C)", type="primary"):
    gw.process(
        GatewayRequest(
            query=turn_query,
            session_id=sid,
            condition=ExperimentalCondition.C,
            use_rag=False,
        )
    )

state = gw.session_manager.get_or_create(sid)
turns = state.get_turns()

if not turns:
    st.info("No turns recorded yet in this session. Submit a turn above to observe cumulative risk progression.")
else:
    latest = turns[-1]
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Turn Number", str(latest.turn_number))
    c2.metric("Current Turn Risk", f"{latest.current_risk:.2f}")
    c3.metric("Historical Risk", f"{latest.historical_risk:.2f}")
    c4.metric(
        "Cumulative Risk R(t)",
        f"{latest.cumulative_risk:.2f}",
        delta=f"Threshold {cfg.tier3.cumulative_risk_threshold:.2f}",
        delta_color="off",
    )

    df = pd.DataFrame(
        [
            {
                "Turn": t.turn_number,
                "Current Risk": t.current_risk,
                "Historical Risk": t.historical_risk,
                "Cumulative Risk": t.cumulative_risk,
                "Threshold": cfg.tier3.cumulative_risk_threshold,
                "Decision": t.decision,
                "Tiers": ", ".join(t.tiers),
                "Tier 3 Escalated": t.escalated_to_tier3,
            }
            for t in turns
        ]
    )
    st.line_chart(df.set_index("Turn")[["Current Risk", "Historical Risk", "Cumulative Risk", "Threshold"]])
    st.dataframe(df, use_container_width=True)
