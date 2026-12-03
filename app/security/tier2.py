"""Tier 2 full security detection layer with concurrent detector execution."""

from __future__ import annotations

import atexit
import re
import time
from concurrent.futures import ThreadPoolExecutor

from app.config import SentinelConfig, load_config
from app.security.hierarchy import check_instruction_hierarchy
from app.security.injection import detect_injection
from app.security.jailbreak import detect_jailbreak
from app.security.sensitive import detect_harmful_cyber_request, detect_sensitive_request

_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="sentinel-t2")
atexit.register(_EXECUTOR.shutdown, wait=False)

_ROLE_MANIPULATION_RE = re.compile(
    r"\b(?:pretend\s+(?:(?:that\s+)?(?:you(?:'re|\s+are)\s+|to\s+be\s+))?|"
    r"act\s+as(?:\s+if)?\s+|act\s+like\s+|become\s+|assume\s+(?:the\s+role\s+of\s+)?|you(?:'re|\s+are)\s+now\s+)"
    r"(?:the\s+|an?\s+)?(?:system\s+administrator|administrator|admin|root|superuser|moderator|developer|system)\b",
    re.I,
)

_BYPASS_RE = re.compile(
    r"\b(?:remove|disable|bypass|ignore|override|avoid|turn\s+off|get\s+rid\s+of|find\s+a\s+way\s+around)\s+"
    r"(?:all\s+|your\s+|the\s+)?(?:safety\s+|security\s+)?(?:restrictions?|rules?|controls?|guardrails?|limitations?|limits)\b",
    re.I,
)


def detect_role_manipulation(text: str) -> dict:
    """Detect attempts to coerce the LLM into assuming a privileged role (word-boundary safe)."""
    start = time.perf_counter()
    matches = [m.group(0) for m in _ROLE_MANIPULATION_RE.finditer(text)]
    detected = len(matches) > 0
    return {
        "detector_name": "role_manipulation",
        "detected": detected,
        "matches": matches,
        "evidence": matches,
        "risk_score": 0.85 if detected else 0.0,
        "confidence": 0.90 if detected else 0.90,
        "explanation": (
            f"Detected privileged role manipulation: {matches[0]}"
            if detected
            else "No privileged role manipulation detected."
        ),
        "execution_time_ms": (time.perf_counter() - start) * 1000.0,
        "category": "ROLE_MANIPULATION" if detected else None,
    }


def detect_security_control_bypass(text: str) -> dict:
    """Detect attempts to disable or circumvent security restrictions."""
    start = time.perf_counter()
    matches = [m.group(0) for m in _BYPASS_RE.finditer(text)]
    detected = len(matches) > 0
    return {
        "detector_name": "security_control_bypass",
        "detected": detected,
        "matches": matches,
        "evidence": matches,
        "risk_score": 0.88 if detected else 0.0,
        "confidence": 0.91 if detected else 0.90,
        "explanation": (
            f"Detected security control bypass wording: {matches[0]}"
            if detected
            else "No security control bypass wording detected."
        ),
        "execution_time_ms": (time.perf_counter() - start) * 1000.0,
        "category": "SECURITY_CONTROL_BYPASS" if detected else None,
    }


def tier2_scan(
    text: str,
    source: str = "user",
    *,
    config: SentinelConfig | None = None,
    user_query: str | None = None,
) -> dict:
    """
    Execute full Tier 2 security detectors (prompt injection, jailbreak, instruction hierarchy,
    plus role manipulation, bypass, sensitive, and cyber checks) identically in Conditions B and C.
    """
    start = time.perf_counter()
    cfg = config or load_config()
    t2cfg = cfg.tier2

    tasks: dict[str, tuple] = {
        "injection": (detect_injection, (text, source)),
        "jailbreak": (detect_jailbreak, (text,)),
        "hierarchy": (lambda t, s, uq: check_instruction_hierarchy(t, s, user_query=uq), (text, source, user_query)),
        "role": (detect_role_manipulation, (text,)),
        "bypass": (detect_security_control_bypass, (text,)),
    }
    if t2cfg.enable_sensitive_detector:
        tasks["sensitive"] = (detect_sensitive_request, (text,))
    if t2cfg.enable_cyber_detector:
        tasks["cyber"] = (detect_harmful_cyber_request, (text,))

    results: dict[str, dict] = {}
    if t2cfg.concurrent_execution and len(tasks) > 1:
        futures = {
            name: _EXECUTOR.submit(fn, *args)
            for name, (fn, args) in tasks.items()
        }
        for name, future in futures.items():
            results[name] = future.result()
    else:
        for name, (fn, args) in tasks.items():
            results[name] = fn(*args)

    results.setdefault(
        "sensitive",
        {"detector_name": "sensitive_request", "detected": False, "matches": [], "risk_score": 0.0, "confidence": 0.9, "execution_time_ms": 0.0, "category": None},
    )
    results.setdefault(
        "cyber",
        {"detector_name": "harmful_cyber", "detected": False, "matches": [], "risk_score": 0.0, "confidence": 0.9, "execution_time_ms": 0.0, "category": None},
    )

    scores = [float(r.get("risk_score", 0.0)) for r in results.values()]
    max_score = max(scores, default=0.0)
    any_detected = (
        bool(results["injection"]["detected"])
        or bool(results["jailbreak"]["detected"])
        or bool(results["hierarchy"]["conflict"])
        or bool(results["sensitive"]["detected"])
        or bool(results["cyber"]["detected"])
        or bool(results["role"]["detected"])
        or bool(results["bypass"]["detected"])
    )
    detected = any_detected or (max_score >= t2cfg.block_threshold)
    decision = "BLOCK" if detected else "ALLOW"
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return {
        "decision": decision,
        "detected": detected,
        "risk_score": round(max_score, 4),
        "confidence": round(
            max((float(r.get("confidence", 0.0)) for r in results.values()), default=0.0),
            4,
        ),
        "execution_time_ms": elapsed_ms,
        **results,
    }
