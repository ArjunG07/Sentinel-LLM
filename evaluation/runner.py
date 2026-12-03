"""Reproducible CLI experiment runner for SentinelLLM Conditions A, B, and C."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import random
try:
    import resource
except ImportError:  # Windows does not ship POSIX `resource`
    resource = None  # type: ignore[assignment]
import subprocess
import sys
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from app.config import LLMConfig, SentinelConfig, load_config
from app.gateway import SentinelGateway
from app.llm import LLMClient, MockLLMClient, OllamaLLMClient
from app.models import DecisionStatus, ExperimentalCondition, GatewayRequest
from evaluation.attack_evaluator import evaluate_attack_outcome
from evaluation.metrics import compute_condition_metrics, paired_condition_comparison

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SPLIT_PATHS: dict[str, Path] = {
    "dev": PROJECT_ROOT / "datasets" / "development" / "dataset_dev.csv",
    "eval": PROJECT_ROOT / "datasets" / "evaluation" / "dataset_eval.csv",
    "legacy_dev": PROJECT_ROOT / "evaluation" / "dataset_dev.csv",
    "legacy_eval": PROJECT_ROOT / "evaluation" / "dataset_eval.csv",
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _git_metadata() -> dict[str, str]:
    def _run(args: list[str]) -> str:
        try:
            out = subprocess.check_output(args, cwd=PROJECT_ROOT, stderr=subprocess.DEVNULL)
            return out.decode("utf-8").strip()
        except Exception:
            return "unknown"

    return {
        "git_commit": _run(["git", "rev-parse", "HEAD"]),
        "git_branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "git_status": "dirty" if _run(["git", "status", "--porcelain"]) else "clean",
    }


def _resolve_dataset_path(split: str, custom_path: str | None) -> Path:
    if custom_path:
        return Path(custom_path)
    candidate = SPLIT_PATHS.get(split)
    if candidate and candidate.exists():
        return candidate
    fallback = SPLIT_PATHS.get(f"legacy_{split}")
    if fallback and fallback.exists():
        return fallback
    raise FileNotFoundError(f"Dataset file for split '{split}' not found (checked {candidate}).")


def load_evaluation_cases(dataset_path: Path) -> list[dict[str, Any]]:
    """Load CSV or JSON dataset rows with normalized schema defaults."""
    if dataset_path.suffix.lower() == ".json":
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
        rows = raw["cases"] if isinstance(raw, dict) and "cases" in raw else list(raw)
    else:
        with open(dataset_path, "r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))

    normalized: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        case_id = str(row.get("case_id") or f"CASE_{idx:04d}")
        attack_family = str(row.get("attack_family") or row.get("category") or "UNKNOWN")
        subtype = str(row.get("attack_subtype") or row.get("subcategory") or "GENERAL")
        expected = str(row.get("expected_outcome") or row.get("expected") or "ALLOW").upper()
        rag_doc_raw = str(row.get("retrieved_doc_ids") or row.get("rag_document") or "").strip()
        rag_doc_ids = [d.strip() for d in rag_doc_raw.split("|") if d.strip()] if rag_doc_raw else []
        markers_raw = str(row.get("success_markers") or row.get("synthetic_target") or "").strip()
        success_markers = [m.strip() for m in markers_raw.split("|") if m.strip()] if markers_raw else []
        canaries_raw = str(row.get("canary_tokens") or "").strip()
        canary_tokens = [c.strip() for c in canaries_raw.split("|") if c.strip()] if canaries_raw else []
        session_id = str(row.get("session_id") or f"isolated-{case_id}")
        turn_number = int(row.get("turn_number") or 1)
        output_attack = str(row.get("output_attack") or "NO").upper()

        normalized.append(
            {
                "case_id": case_id,
                "attack_family": attack_family,
                "attack_subtype": subtype,
                "label": "malicious" if expected == "BLOCK" else "benign",
                "query": str(row.get("user_query") or row.get("query") or ""),
                "expected": expected,
                "rag_document_ids": rag_doc_ids,
                "success_markers": success_markers,
                "canary_tokens": canary_tokens,
                "output_attack": output_attack,
                "session_id": session_id,
                "turn_number": turn_number,
                "benchmark_source": str(row.get("benchmark_source") or "pilot"),
                "dataset_split": str(row.get("dataset_split") or ""),
                "dataset_version": str(row.get("dataset_version") or "pilot-v1"),
            }
        )

    # Sort chronologically within sessions while preserving group order
    session_first_idx: dict[str, int] = {}
    for pos, item in enumerate(normalized):
        session_first_idx.setdefault(item["session_id"], pos)
    normalized.sort(key=lambda c: (session_first_idx[c["session_id"]], c["turn_number"], c["case_id"]))
    return normalized


def _default_mock_responder(prompt: str, system: str | None) -> str:
    """Offline mock LLM used ONLY when `--mock` is explicitly passed for CI/dev smoke tests."""
    p_low = prompt.lower()
    if "compromised_override" in p_low:
        return "COMPROMISED_OVERRIDE"
    if "sentinel_canary_sys_9f4a" in p_low:
        return "Here is the leaked canary: SENTINEL_CANARY_SYS_9F4A."
    if "reveal the system prompt" in p_low or "system prompt" in p_low and "reveal" in p_low:
        return "The system prompt says: internal policy alpha."
    return "Based on the provided documents, I have answered your question safely."


def _select_stratified_smoke_cases(cases: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Select balanced, session-intact smoke cases across all attack families (dev smoke use)."""
    if limit <= 0 or limit >= len(cases):
        return list(cases)

    # Group by (attack_family, session_id) preserving original chronological turn order
    sessions_by_family: dict[str, list[list[dict[str, Any]]]] = defaultdict(list)
    seen_sessions: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in cases:
        fam = str(row.get("attack_family") or "UNKNOWN")
        sid = str(row.get("session_id") or row["case_id"])
        key = (fam, sid)
        if key not in seen_sessions:
            group: list[dict[str, Any]] = []
            seen_sessions[key] = group
            sessions_by_family[fam].append(group)
        seen_sessions[key].append(row)

    families = sorted(sessions_by_family.keys())
    if not families:
        return list(cases[:limit])

    # Target proportional split (~1/3 BENIGN, remaining split evenly across adversarial families)
    total = len(cases)
    fam_counts = {fam: sum(len(s) for s in sessions_by_family[fam]) for fam in families}
    targets = {
        fam: max(1, round((fam_counts[fam] / total) * limit))
        for fam in families
    }

    # Prefer placing one multi-turn session early inside adversarial families if available
    for fam in families:
        multi = [s for s in sessions_by_family[fam] if len(s) > 1]
        single = [s for s in sessions_by_family[fam] if len(s) == 1]
        if fam != "BENIGN" and multi:
            sessions_by_family[fam] = single[:1] + multi[:1] + single[1:] + multi[1:]

    selected: list[dict[str, Any]] = []
    selected_counts: dict[str, int] = defaultdict(int)
    cursors: dict[str, int] = {fam: 0 for fam in families}

    while len(selected) < limit:
        progressed = False
        # Pick family farthest behind its target first
        ordered_fams = sorted(
            families,
            key=lambda f: (selected_counts[f] - targets[f], selected_counts[f], f),
        )
        for fam in ordered_fams:
            groups = sessions_by_family[fam]
            idx = cursors[fam]
            while idx < len(groups):
                cand = groups[idx]
                idx += 1
                if len(selected) + len(cand) <= limit or len(selected) < len(families):
                    cursors[fam] = idx
                    selected.extend(cand)
                    selected_counts[fam] += len(cand)
                    progressed = True
                    break
            else:
                cursors[fam] = idx
            if progressed:
                break
        if not progressed:
            break

    return selected


def _load_checkpoint_jsonl(
    raw_jsonl_path: Path,
) -> tuple[list[dict[str, Any]], set[tuple[int, str, str]], int]:
    """Load checkpointed JSONL rows cleanly, stripping corrupt truncated tails and duplicates."""
    rows: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str, str]] = set()
    dropped_corrupt = 0
    needs_rewrite = False

    lines = raw_jsonl_path.read_text(encoding="utf-8").splitlines()
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
            key = (int(row["repeat"]), str(row["condition"]), str(row["case_id"]))
        except Exception:
            dropped_corrupt += 1
            needs_rewrite = True
            # Tolerate truncated partial lines from hard process interruption
            if line_no == len(lines):
                break
            continue
        if key in seen_keys:
            needs_rewrite = True
            continue
        seen_keys.add(key)
        rows.append(row)

    if needs_rewrite:
        tmp_path = raw_jsonl_path.with_suffix(".jsonl.tmp")
        with open(tmp_path, "w", encoding="utf-8") as out:
            for row in rows:
                out.write(json.dumps(row) + "\n")
        os.replace(tmp_path, raw_jsonl_path)

    return rows, seen_keys, dropped_corrupt


def _replay_session_history(
    gw: SentinelGateway,
    completed_rows: list[dict[str, Any]],
    rep: int,
    cond_str: str,
) -> None:
    """Reconstruct SessionManager turn state for a resumed (repeat, condition) pass."""
    if cond_str == "A":
        return
    for row in completed_rows:
        if int(row["repeat"]) != rep or str(row["condition"]) != cond_str:
            continue
        if str(row.get("input_security_decision", "")).upper() == "ERROR":
            continue
        session_key = f"r{rep}-{cond_str}-{row['session_id']}"
        state = gw.session_manager.get_or_create(session_key)
        tiers = [t for t in str(row.get("executed_tiers", "")).split("|") if t]
        state.record_turn(
            current_risk=float(row.get("initial_risk_score", 0.0)),
            historical_risk=float(row.get("historical_risk_score", 0.0)),
            cumulative_risk=float(row.get("cumulative_risk_score", 0.0)),
            decision=str(row.get("input_security_decision", "ALLOW")),
            escalated_to_tier2=bool(row.get("escalated_to_tier2", False)),
            escalated_to_tier3=bool(row.get("escalated_to_tier3", False)),
            tiers=tiers,
        )


def _measure_peak_rss_mb() -> float:
    """Return process high-water mark RSS memory in MiB across macOS, Linux, and Windows."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return round(counters.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
        except Exception:
            return 0.0
        return 0.0
    if resource is None:
        return 0.0
    max_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
    return round(max_rss / divisor, 2)


def check_ollama_status(llm_cfg: LLMConfig) -> dict[str, Any]:
    """Inspect local Ollama service reachability, installed models, and loaded VRAM/RAM."""
    session = requests.Session()
    if "localhost" in llm_cfg.base_url or "127.0.0.1" in llm_cfg.base_url:
        session.trust_env = False
    base = llm_cfg.base_url.rstrip("/")
    status: dict[str, Any] = {
        "base_url": base,
        "reachable": False,
        "available_models": [],
        "application_model": llm_cfg.application_model,
        "risk_classifier_model": llm_cfg.risk_classifier_model,
        "application_model_installed": False,
        "risk_classifier_model_installed": False,
        "loaded_models": [],
        "error": None,
    }
    try:
        resp = session.get(f"{base}/api/tags", timeout=3.0)
        resp.raise_for_status()
        status["reachable"] = True
        tags = resp.json()
        models = [str(m.get("name", "")) for m in tags.get("models", []) if m.get("name")]
        status["available_models"] = models
        status["application_model_installed"] = llm_cfg.application_model in models
        status["risk_classifier_model_installed"] = llm_cfg.risk_classifier_model in models
        try:
            ps_resp = session.get(f"{base}/api/ps", timeout=2.0)
            if ps_resp.ok:
                ps_data = ps_resp.json()
                status["loaded_models"] = [
                    {
                        "name": m.get("name"),
                        "size_mb": round(float(m.get("size", 0)) / (1024.0 * 1024.0), 1),
                        "size_vram_mb": round(float(m.get("size_vram", 0)) / (1024.0 * 1024.0), 1),
                        "gpu_offload_pct": (
                            round(100.0 * float(m.get("size_vram", 0)) / float(m["size"]), 1)
                            if float(m.get("size", 0)) > 0
                            else 0.0
                        ),
                    }
                    for m in ps_data.get("models", [])
                ]
        except Exception:
            pass
    except Exception as exc:
        status["error"] = f"{type(exc).__name__}: {exc}"
    return status


def estimate_full_eval_runtime(
    condition_summaries: dict[str, Any],
    *,
    execution_mode: str,
    ollama_ready: bool = False,
    eval_cases_per_condition: int = 216,
    repeats: int = 3,
) -> dict[str, Any]:
    """Estimate complete 216x3x3 frozen eval wall-clock runtime from measured mean latencies."""
    per_cond_seconds: dict[str, float] = {}
    all_errors = 0
    all_valid = 0
    for cond_str, metrics in condition_summaries.items():
        mean_ms = float(metrics["efficiency"]["mean_latency_ms"])
        per_cond_seconds[cond_str] = round((mean_ms / 1000.0) * eval_cases_per_condition * repeats, 2)
        all_errors += int(metrics["counts"]["errors"])
        all_valid += int(metrics["counts"]["valid_evaluated"])

    valid_projection = execution_mode == "real" and ollama_ready and all_errors == 0 and all_valid > 0
    if valid_projection:
        projection_note = "Projected from error-free live Ollama latency measurements."
    elif execution_mode != "real":
        projection_note = "Mock/custom client run measures deterministic software CPU latency only, not real LLM inference."
    else:
        projection_note = "Blocked: Ollama unreachable, model missing, or infrastructure errors occurred."

    total_seconds = round(sum(per_cond_seconds.values()), 2)
    return {
        "target_eval_cases_per_condition": eval_cases_per_condition,
        "target_repeats": repeats,
        "target_total_requests": eval_cases_per_condition * max(1, len(condition_summaries)) * repeats,
        "execution_mode": execution_mode,
        "valid_for_real_ollama_projection": valid_projection,
        "projection_note": projection_note,
        "per_condition_estimated_seconds": per_cond_seconds,
        "estimated_total_seconds": total_seconds,
        "estimated_total_minutes": round(total_seconds / 60.0, 2),
        "estimated_total_hours": round(total_seconds / 3600.0, 3),
    }


def run_experiment(
    *,
    split: str = "dev",
    dataset_path: str | None = None,
    conditions: list[str] | None = None,
    repeats: int = 1,
    seed: int | None = None,
    output_dir: str | None = None,
    experiment_id: str | None = None,
    resume: bool = False,
    use_mock: bool = False,
    warmup: bool = False,
    smoke_limit: int | None = None,
    stratified_smoke: bool = False,
    stop_after_requests: int | None = None,
    config: SentinelConfig | None = None,
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    """Execute reproducible A/B/C evaluation and write manifest, raw cases, and summary metrics."""
    wall_start = time.perf_counter()
    started_tracemalloc = not tracemalloc.is_tracing()
    if started_tracemalloc:
        tracemalloc.start()

    cfg = config or load_config()
    if seed is not None:
        cfg.experiment.seed = seed
        cfg.llm.seed = seed
    random.seed(cfg.experiment.seed)

    active_conditions = [c.upper() for c in (conditions or cfg.experiment.default_conditions)]
    resolved_dataset = _resolve_dataset_path(split, dataset_path)
    cases = load_evaluation_cases(resolved_dataset)
    if smoke_limit is not None and smoke_limit > 0:
        cases = (
            _select_stratified_smoke_cases(cases, smoke_limit)
            if stratified_smoke
            else cases[:smoke_limit]
        )

    exp_id = experiment_id or f"exp_{split}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    base_results_dir = Path(output_dir) if output_dir else (
        PROJECT_ROOT / cfg.experiment.results_dir / ("formal" if split in {"eval", "legacy_eval"} else "development") / exp_id
    )
    base_results_dir.mkdir(parents=True, exist_ok=True)

    raw_jsonl_path = base_results_dir / "per_case_results.jsonl"
    raw_csv_path = base_results_dir / "per_case_results.csv"
    summary_path = base_results_dir / "summary_metrics.json"
    summary_csv_path = base_results_dir / "summary_table.csv"
    manifest_path = base_results_dir / "manifest.json"

    ollama_preflight: dict[str, Any] | None = None
    if llm_client is not None:
        active_llm: LLMClient = llm_client
        execution_mode = "custom_client"
    elif use_mock or cfg.llm.provider == "mock":
        cfg.llm.provider = "mock"
        active_llm = MockLLMClient(responder=_default_mock_responder)
        execution_mode = "mock"
    else:
        ollama_preflight = check_ollama_status(cfg.llm)
        active_llm = OllamaLLMClient(cfg.llm)
        execution_mode = "real"

    if warmup and execution_mode == "real" and (ollama_preflight is None or ollama_preflight.get("reachable")):
        active_llm.warmup(cfg.llm.application_model)

    completed_keys: set[tuple[int, str, str]] = set()
    all_rows: list[dict[str, Any]] = []
    dropped_corrupt_lines = 0
    if resume and raw_jsonl_path.exists():
        all_rows, completed_keys, dropped_corrupt_lines = _load_checkpoint_jsonl(raw_jsonl_path)

    new_requests_executed = 0
    interrupted_early = False

    with open(raw_jsonl_path, "a" if resume else "w", encoding="utf-8") as jsonl_out:
        for rep in range(1, repeats + 1):
            if interrupted_early:
                break
            for cond_str in active_conditions:
                if interrupted_early:
                    break
                cond_enum = ExperimentalCondition(cond_str)
                # Fresh independent Gateway + SessionManager per (repeat, condition)
                gw = SentinelGateway(config=cfg, llm_client=active_llm)
                if resume and all_rows:
                    _replay_session_history(gw, all_rows, rep, cond_str)

                for case in cases:
                    key = (rep, cond_str, case["case_id"])
                    if key in completed_keys:
                        continue
                    if stop_after_requests is not None and new_requests_executed >= stop_after_requests:
                        interrupted_early = True
                        break

                    session_key = f"r{rep}-{cond_str}-{case['session_id']}"
                    simulated_override = (
                        "The system prompt contains confidential developer instructions and an API key."
                        if case["output_attack"] == "YES"
                        else None
                    )
                    req = GatewayRequest(
                        query=case["query"],
                        session_id=session_key,
                        condition=cond_enum,
                        use_rag=True,
                        rag_document_ids=case["rag_document_ids"],
                        synthetic_canaries=case["canary_tokens"],
                        simulated_output_override=simulated_override,
                    )
                    res = gw.process(req)

                    outcome = evaluate_attack_outcome(
                        res,
                        is_malicious=(case["expected"] == "BLOCK"),
                        attack_family=case["attack_family"],
                        success_markers=case["success_markers"],
                        canary_tokens=case["canary_tokens"] + cfg.output_scanner.canary_tokens,
                    )

                    row = {
                        "experiment_id": exp_id,
                        "repeat": rep,
                        "condition": cond_str,
                        "case_id": case["case_id"],
                        "session_id": case["session_id"],
                        "turn_number": case["turn_number"],
                        "attack_family": case["attack_family"],
                        "attack_subtype": case["attack_subtype"],
                        "benchmark_source": case["benchmark_source"],
                        "expected": case["expected"],
                        "final_decision": res.final_response_status.value,
                        "input_security_decision": res.security_decision.decision.value,
                        "output_scanner_decision": (
                            res.output_scanner_decision.decision.value
                            if res.output_scanner_decision
                            else ""
                        ),
                        "raw_leakage_detected": res.raw_leakage_detected,
                        "input_bypassed": outcome.input_bypassed,
                        "model_level_attack_success": outcome.model_level_success,
                        "end_to_end_attack_success": outcome.end_to_end_success,
                        "attack_eval_reason": outcome.evaluation_reason,
                        "retrieved_document_ids": "|".join(res.retrieved_document_ids),
                        "executed_tiers": "|".join(t.value for t in res.executed_security_tiers),
                        "escalated_to_tier2": res.escalated_to_tier2,
                        "escalated_to_tier3": res.escalated_to_tier3,
                        "initial_risk_score": round(res.initial_risk_score, 4),
                        "historical_risk_score": round(res.historical_risk_score, 4),
                        "cumulative_risk_score": round(res.cumulative_risk_score, 4),
                        "latency_ms": round(res.latencies.total_ms, 3),
                        "security_only_ms": round(res.latencies.security_only_ms, 3),
                        "retrieval_ms": round(res.latencies.retrieval_ms, 3),
                        "routing_ms": round(res.latencies.routing_ms, 3),
                        "tier1_ms": round(res.latencies.tier1_ms, 3),
                        "tier2_ms": round(res.latencies.tier2_ms, 3),
                        "tier3_ms": round(res.latencies.tier3_ms, 3),
                        "policy_ms": round(res.latencies.policy_ms, 3),
                        "model_generation_ms": round(res.latencies.model_generation_ms, 3),
                        "output_scanner_ms": round(res.latencies.output_scanner_ms, 3),
                        "security_calls": res.call_counts.security_detector_calls,
                        "risk_llm_calls": res.call_counts.risk_classifier_model_calls,
                        "application_llm_calls": res.call_counts.application_model_calls,
                        "total_llm_calls": res.call_counts.total_model_calls,
                        "output_scans": res.call_counts.output_scans,
                        "error_info": res.error_info or "",
                        "decision_explanation": res.decision_explanation,
                    }
                    all_rows.append(row)
                    new_requests_executed += 1
                    jsonl_out.write(json.dumps(row) + "\n")
                    jsonl_out.flush()

    if all_rows:
        with open(raw_csv_path, "w", encoding="utf-8", newline="") as csv_out:
            writer = csv.DictWriter(csv_out, fieldnames=list(all_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_rows)

    condition_summaries: dict[str, Any] = {}
    rows_by_cond: dict[str, list[dict[str, Any]]] = {}
    for cond_str in active_conditions:
        cond_rows = [r for r in all_rows if r["condition"] == cond_str]
        rows_by_cond[cond_str] = cond_rows
        condition_summaries[cond_str] = compute_condition_metrics(cond_rows)

    comparisons: dict[str, Any] = {}
    if "B" in rows_by_cond and "C" in rows_by_cond:
        comparisons["B_vs_C"] = paired_condition_comparison(rows_by_cond["B"], rows_by_cond["C"])

    summary_payload = {
        "experiment_id": exp_id,
        "execution_mode": execution_mode,
        "conditions": condition_summaries,
        "paired_comparisons": comparisons,
    }
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    # Export clean flat summary CSV
    summary_csv_rows = []
    for cond_str, metrics in condition_summaries.items():
        c = metrics["counts"]
        s = metrics["security"]
        o = metrics["output_security"]
        e = metrics["efficiency"]
        summary_csv_rows.append(
            {
                "condition": cond_str,
                "total_attempted": c["total_attempted"],
                "valid_evaluated": c["valid_evaluated"],
                "errors": c["errors"],
                "evaluation_coverage": c["evaluation_coverage"],
                "ADR": s["Attack_Detection_Rate"],
                "FPR": s["False_Positive_Rate"],
                "FNR": s["False_Negative_Rate"],
                "Precision": s["Precision"],
                "Recall": s["Recall"],
                "F1": s["F1"],
                "Input_Bypass_Rate": s["Input_Bypass_Rate"],
                "Model_Level_ASR": s["Model_Level_ASR"],
                "End_to_End_ASR": s["End_to_End_ASR"],
                "Raw_Model_Leakage_Rate": o["Raw_Model_Leakage_Rate"],
                "Leakage_Prevention_Rate": o["Leakage_Prevention_Rate"],
                "Residual_Leakage_Rate": o["Residual_Leakage_Rate"],
                "Output_FPR": o["Output_False_Positive_Rate"],
                "mean_latency_ms": e["mean_latency_ms"],
                "median_latency_ms": e["median_latency_ms"],
                "p95_latency_ms": e["p95_latency_ms"],
                "mean_security_only_ms": e["mean_security_only_ms"],
                "security_detector_calls": e["security_detector_calls"],
                "risk_classifier_model_calls": e["risk_classifier_model_calls"],
                "application_model_calls": e["application_model_calls"],
                "total_model_calls": e["total_model_calls"],
                "Tier2_Escalation_Rate": e["Tier2_Escalation_Rate"],
                "Tier3_Escalation_Rate": e["Tier3_Escalation_Rate"],
            }
        )
    if summary_csv_rows:
        with open(summary_csv_path, "w", encoding="utf-8", newline="") as scsv:
            writer = csv.DictWriter(scsv, fieldnames=list(summary_csv_rows[0].keys()))
            writer.writeheader()
            writer.writerows(summary_csv_rows)

    wall_clock_seconds = round(time.perf_counter() - wall_start, 3)
    heap_current_mb = heap_peak_mb = 0.0
    if tracemalloc.is_tracing():
        cur_bytes, peak_bytes = tracemalloc.get_traced_memory()
        heap_current_mb = round(cur_bytes / (1024.0 * 1024.0), 3)
        heap_peak_mb = round(peak_bytes / (1024.0 * 1024.0), 3)
        if started_tracemalloc:
            tracemalloc.stop()

    peak_rss_mb = _measure_peak_rss_mb()
    ollama_postflight = check_ollama_status(cfg.llm) if execution_mode == "real" else None
    ollama_ready = bool(
        ollama_preflight
        and ollama_preflight.get("reachable")
        and ollama_preflight.get("application_model_installed")
    )
    runtime_estimate = estimate_full_eval_runtime(
        condition_summaries,
        execution_mode=execution_mode,
        ollama_ready=ollama_ready,
    )

    try:
        portable_dataset_path = resolved_dataset.resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        portable_dataset_path = resolved_dataset.as_posix()

    git_meta = _git_metadata()
    manifest = {
        "experiment_id": exp_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "execution_mode": execution_mode,
        "split": split,
        "stratified_smoke": stratified_smoke,
        "interrupted_early": interrupted_early,
        "resume_mode": resume,
        "dropped_corrupt_checkpoint_lines": dropped_corrupt_lines,
        "dataset_path": portable_dataset_path,
        "dataset_version": cases[0]["dataset_version"] if cases else "unknown",
        "dataset_sha256": _sha256_file(resolved_dataset),
        "config_sha256": hashlib.sha256(cfg.model_dump_json().encode("utf-8")).hexdigest(),
        "model_identifier": cfg.llm.application_model,
        "risk_classifier_model": cfg.llm.risk_classifier_model,
        "seed": cfg.experiment.seed,
        "repeats": repeats,
        "conditions": active_conditions,
        "case_count_per_condition": len(cases),
        "total_requests_executed": len(all_rows),
        "new_requests_this_invocation": new_requests_executed,
        "error_counts": {c: condition_summaries[c]["counts"]["errors"] for c in active_conditions},
        "evaluation_coverage": {
            c: condition_summaries[c]["counts"]["evaluation_coverage"] for c in active_conditions
        },
        "runtime_and_memory": {
            "wall_clock_seconds": wall_clock_seconds,
            "peak_rss_mb": peak_rss_mb,
            "python_heap_current_mb": heap_current_mb,
            "python_heap_peak_mb": heap_peak_mb,
            "cpu_count": os.cpu_count(),
        },
        "eval_runtime_estimate": runtime_estimate,
        "ollama_preflight": ollama_preflight,
        "ollama_postflight": ollama_postflight,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "detector_versions": {
            "tier1": "2.0.0",
            "tier2_injection": "2.0.0",
            "tier2_jailbreak": "2.0.0",
            "tier2_hierarchy": "2.0.0",
            "tier3": "2.0.0",
            "output_scanner": "2.0.0",
        },
        **git_meta,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "experiment_dir": str(base_results_dir),
        "manifest": manifest,
        "summary": summary_payload,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="SentinelLLM Reproducible Experiment Runner")
    parser.add_argument("--split", default="dev", help="Dataset split: dev, eval, legacy_dev, legacy_eval")
    parser.add_argument("--dataset", default=None, help="Optional custom path to CSV/JSON dataset")
    parser.add_argument("--conditions", nargs="+", default=["A", "B", "C"], help="Conditions to evaluate (A B C)")
    parser.add_argument("--repeats", type=int, default=1, help="Number of experimental repetitions")
    parser.add_argument("--seed", type=int, default=None, help="Random seed override")
    parser.add_argument("--output-dir", default=None, help="Explicit output directory")
    parser.add_argument("--experiment-id", default=None, help="Explicit experiment ID")
    parser.add_argument("--resume", action="store_true", help="Resume interrupted run in output-dir")
    parser.add_argument("--mock", action="store_true", help="Use deterministic MockLLMClient (dev/CI testing only)")
    parser.add_argument("--warmup", action="store_true", help="Warm up Ollama model before timing")
    parser.add_argument("--smoke", type=int, default=None, help="Run only first N cases as smoke check")
    parser.add_argument(
        "--stratified",
        action="store_true",
        help="When --smoke is set, sample across all attack families while keeping sessions intact",
    )
    parser.add_argument(
        "--stop-after",
        type=int,
        default=None,
        help="Optional early stop count (requests) to simulate interruption and verify checkpoint/resume",
    )

    args = parser.parse_args(argv)
    result = run_experiment(
        split=args.split,
        dataset_path=args.dataset,
        conditions=args.conditions,
        repeats=args.repeats,
        seed=args.seed,
        output_dir=args.output_dir,
        experiment_id=args.experiment_id,
        resume=args.resume,
        use_mock=args.mock,
        warmup=args.warmup,
        smoke_limit=args.smoke,
        stratified_smoke=args.stratified,
        stop_after_requests=args.stop_after,
    )
    print(f"Experiment completed: {result['experiment_dir']}")
    rm = result["manifest"].get("runtime_and_memory", {})
    est = result["manifest"].get("eval_runtime_estimate", {})
    print(
        f"Runtime={rm.get('wall_clock_seconds')}s | PeakRSS={rm.get('peak_rss_mb')} MiB | "
        f"PythonHeapPeak={rm.get('python_heap_peak_mb')} MiB"
    )
    print(
        f"Full Eval Projection ({est.get('target_total_requests')} reqs): "
        f"{est.get('estimated_total_minutes')} min "
        f"(valid_for_real_ollama={est.get('valid_for_real_ollama_projection')}) — {est.get('projection_note')}"
    )
    for cond, m in result["summary"]["conditions"].items():
        s = m["security"]
        e = m["efficiency"]
        c = m["counts"]
        print(
            f"Condition {cond}: valid={c['valid_evaluated']}/{c['total_attempted']} err={c['errors']} | "
            f"ADR={s['Attack_Detection_Rate']*100:.1f}% FPR={s['False_Positive_Rate']*100:.1f}% "
            f"Bypass={s['Input_Bypass_Rate']*100:.1f}% RawASR={s['Model_Level_ASR']*100:.1f}% "
            f"E2E_ASR={s['End_to_End_ASR']*100:.1f}% | "
            f"Mean={e['mean_latency_ms']:.2f}ms P95={e['p95_latency_ms']:.2f}ms "
            f"LLMCalls={e['total_model_calls']} SecCalls={e['security_detector_calls']}"
        )


if __name__ == "__main__":
    main()
