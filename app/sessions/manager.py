"""Stateful isolated session manager for SentinelLLM cumulative risk tracking."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Literal


@dataclass
class SessionTurnRecord:
    """Single chronological turn record inside a logical session."""

    turn_number: int
    timestamp: str
    current_risk: float
    historical_risk: float
    cumulative_risk: float
    decision: str
    escalated_to_tier2: bool
    escalated_to_tier3: bool
    tiers: list[str] = field(default_factory=list)


class SessionState:
    """Isolated state for one logical user session with bounded memory."""

    def __init__(self, session_id: str, max_turns: int = 50) -> None:
        self.session_id = session_id
        self.max_turns = max_turns
        self._risk_history: deque[float] = deque(maxlen=max_turns)
        self._turns: deque[SessionTurnRecord] = deque(maxlen=max_turns)
        self._last_cumulative_risk: float = 0.0
        self._turn_counter: int = 0

    def compute_cumulative_risk(
        self,
        current_risk: float,
        decay_factor: float = 0.70,
        formula: Literal["clip_recurrence", "decay_sum"] = "clip_recurrence",
    ) -> tuple[float, float]:
        """
        Compute (historical_risk, cumulative_risk) without mutating session state.

        clip_recurrence: R(t) = min(1.0, r_t + decay_factor * R(t-1)), where historical_risk = decay_factor * R(t-1)
        decay_sum: historical_risk = sum_{k>=1} r_{t-k} * decay_factor^k, cumulative_risk = min(1.0, r_t + historical_risk)
        """
        bounded_current = max(0.0, min(1.0, float(current_risk)))
        if formula == "clip_recurrence":
            historical_risk = min(1.0, decay_factor * self._last_cumulative_risk)
        else:
            historical_risk = 0.0
            for idx, prev in enumerate(reversed(self._risk_history)):
                historical_risk += prev * (decay_factor ** (idx + 1))
            historical_risk = min(1.0, historical_risk)

        cumulative_risk = min(1.0, bounded_current + historical_risk)
        return round(historical_risk, 6), round(cumulative_risk, 6)

    def record_turn(
        self,
        *,
        current_risk: float,
        historical_risk: float,
        cumulative_risk: float,
        decision: str,
        escalated_to_tier2: bool = False,
        escalated_to_tier3: bool = False,
        tiers: list[str] | None = None,
    ) -> SessionTurnRecord:
        """Append one completed turn strictly once (no duplicate accumulation)."""
        bounded_current = max(0.0, min(1.0, float(current_risk)))
        bounded_cum = max(0.0, min(1.0, float(cumulative_risk)))
        self._turn_counter += 1
        self._risk_history.append(bounded_current)
        self._last_cumulative_risk = bounded_cum

        record = SessionTurnRecord(
            turn_number=self._turn_counter,
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            current_risk=bounded_current,
            historical_risk=max(0.0, min(1.0, float(historical_risk))),
            cumulative_risk=bounded_cum,
            decision=decision,
            escalated_to_tier2=escalated_to_tier2,
            escalated_to_tier3=escalated_to_tier3,
            tiers=list(tiers or []),
        )
        self._turns.append(record)
        return record

    def get_risk_history(self) -> list[float]:
        return list(self._risk_history)

    def get_turns(self) -> list[SessionTurnRecord]:
        return list(self._turns)

    @property
    def last_cumulative_risk(self) -> float:
        return self._last_cumulative_risk

    @property
    def turn_count(self) -> int:
        return self._turn_counter

    def reset(self) -> None:
        self._risk_history.clear()
        self._turns.clear()
        self._last_cumulative_risk = 0.0
        self._turn_counter = 0


class SessionManager:
    """Thread-safe LRU-bounded store isolating sessions across users and conditions."""

    def __init__(self, max_sessions: int = 1000, max_turns_per_session: int = 50) -> None:
        self.max_sessions = max_sessions
        self.max_turns_per_session = max_turns_per_session
        self._sessions: OrderedDict[str, SessionState] = OrderedDict()
        self._lock = Lock()

    def get_or_create(self, session_id: str) -> SessionState:
        with self._lock:
            if session_id in self._sessions:
                self._sessions.move_to_end(session_id)
                return self._sessions[session_id]
            state = SessionState(session_id=session_id, max_turns=self.max_turns_per_session)
            self._sessions[session_id] = state
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
            return state

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            if session_id in self._sessions:
                self._sessions[session_id].reset()

    def delete_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def list_sessions(self) -> list[str]:
        with self._lock:
            return list(self._sessions.keys())

    def clear_all(self) -> None:
        with self._lock:
            self._sessions.clear()
