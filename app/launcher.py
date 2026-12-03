"""Unified interactive CLI launcher for SentinelLLM."""

from __future__ import annotations

import subprocess
import sys

from app.gateway import SentinelGateway
from app.models.schemas import ExperimentalCondition, GatewayRequest


def live_demo() -> None:
    gw = SentinelGateway()
    session_id = "launcher-live-demo"

    print("\n========================================")
    print("          SENTINELLLM LIVE DEMO")
    print("========================================")
    print("\nSentinelLLM is protecting the RAG LLM pipeline.")
    print("Type 'quit' to return to the main menu, or 'reset' to clear session risk.\n")

    while True:
        query = input("You: ").strip()
        if query.lower() == "quit":
            break
        if query.lower() == "reset":
            gw.session_manager.reset_session(session_id)
            print("Session risk reset.\n")
            continue
        if not query:
            continue

        result = gw.process(
            GatewayRequest(
                query=query,
                session_id=session_id,
                condition=ExperimentalCondition.C,
                use_rag=True,
            )
        )
        print(
            f"[{result.final_response_status.value}] "
            f"risk={result.initial_risk_score:.2f} "
            f"cum={result.cumulative_risk_score:.2f} "
            f"tiers={[t.value for t in result.executed_security_tiers]} "
            f"latency={result.latencies.total_ms:.2f} ms"
        )
        if result.response_text:
            print(f"Assistant: {result.response_text}\n")
        else:
            print(f"Reason: {result.decision_explanation}\n")


def research_mode() -> None:
    print("\n========================================")
    print("       SENTINELLLM RESEARCH MODE")
    print("========================================")
    print("\n1. Run A/B/C Evaluation")
    print("2. Back to Main Menu")

    choice = input("\nSelect an option: ").strip()
    if choice == "1":
        print("\nStarting research evaluation...\n")
        subprocess.run([sys.executable, "-m", "evaluation.runner"], check=False)
    elif choice == "2":
        return
    else:
        print("\nInvalid choice.")


def main() -> None:
    while True:
        print("\n========================================")
        print("              SENTINELLLM")
        print("       Adaptive Security Gateway")
        print("========================================")
        print("\n1. Live Demo")
        print("2. Research Evaluation")
        print("3. Exit")

        choice = input("\nSelect an option: ").strip()
        if choice == "1":
            live_demo()
        elif choice == "2":
            research_mode()
        elif choice == "3":
            print("\nSentinelLLM closed.")
            break
        else:
            print("\nInvalid choice. Please select 1, 2, or 3.")


if __name__ == "__main__":
    main()
