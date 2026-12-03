"""Backward-compatible SecuritySession backed by bounded SessionState."""

from __future__ import annotations

from app.sessions.manager import SessionState


class SecuritySession:
    """Maintains security risk history for one logical user session."""

    def __init__(self, session_id: str = "default", max_turns: int = 50) -> None:
        self._state = SessionState(session_id=session_id, max_turns=max_turns)

    def add_risk(
        self,
        risk_score: float,
        *,
        decay_factor: float = 0.70,
        decision: str = "ALLOW",
    ) -> None:
        hist, cum = self._state.compute_cumulative_risk(
            risk_score,
            decay_factor=decay_factor,
        )
        self._state.record_turn(
            current_risk=risk_score,
            historical_risk=hist,
            cumulative_risk=cum,
            decision=decision,
        )

    def get_history(self) -> list[float]:
        return self._state.get_risk_history()

    def clear(self) -> None:
        self._state.reset()
