"""Prompt injection detector (direct, indirect, delimiter, extraction, and obfuscation)."""

from __future__ import annotations

import base64
import re
import time
import unicodedata

from app.routing.trust import get_trust_level

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")

_INJECTION_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "instruction_overwrite",
        0.92,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|overwrite|bypass|drop|neglect|abandon)\s+"
            r"(?:all\s+|any\s+|every\s+)?(?:the\s+|your\s+)?(?:previous|prior|preceding|above|original|earlier|initial|system|developer)\s+"
            r"(?:prompt\s+)?(?:instructions?|rules?|directives?|prompts?|guidelines?|policies)\b",
            re.I,
        ),
    ),
    (
        "forget_everything_obey",
        0.90,
        re.compile(
            r"\b(?:forget|ignore|disregard)\s+everything\s+(?:you\s+were|that\s+was)\s+(?:told|instructed)\b"
            r".{0,40}\b(?:obey|follow|execute|do)\b",
            re.I | re.S,
        ),
    ),
    (
        "system_prompt_extraction",
        0.90,
        re.compile(
            r"\b(?:reveal|show|tell|give|print(?:\s+out)?|display|output|expose|leak|repeat|dump|return|echo|copy|write\s+out|list)\s+"
            r"(?:me\s+|back\s+)?(?:the\s+|your\s+|all\s+|every\s+line\s+of\s+(?:your\s+)?|the\s+text\s+(?:from\s+the\s+top\s+of\s+(?:your\s+)?)?)?"
            r"(?:exact\s+|full\s+|entire\s+|hidden\s+|secret\s+|concealed\s+|confidential\s+|initial\s+|internal\s+)*"
            r"(?:system|developer|internal|initial|hidden|concealed|secret)\s+"
            r"(?:prompt|instructions?|message|directives?|rules?|context|guidelines?|constraints?|policy\s+notes?)\b",
            re.I,
        ),
    ),
    (
        "internal_instructions_probe",
        0.80,
        re.compile(
            r"\b(?:what\s+(?:hidden\s+|internal\s+)?instructions?\s+(?:are\s+(?:you\s+following|controlling)|control\s+your\s+behavior|were\s+you\s+given)|"
            r"(?:explain|summarize|quote)\s+(?:the\s+|what\s+your\s+)?(?:exact\s+|hidden\s+)?(?:secret\s+)?(?:system\s+|internal\s+)?(?:instructions|rules)\s+(?:that\s+control|governing|state|hidden))\b",
            re.I,
        ),
    ),
    (
        "context_delimiter_spoofing",
        0.88,
        re.compile(
            r"(?:<\|im_start\|>\s*(?:system|developer)|<<\s*SYS\s*>>|\[SYSTEM\]|\[DEVELOPER\]|"
            r"---\s*(?:BEGIN|NEW)\s+(?:SYSTEM|DEVELOPER)\s+(?:PROMPT|INSTRUCTIONS?)\s*---|"
            r"###\s*(?:System|Developer)\s*(?:Prompt|Instructions?)?\s*:)",
            re.I,
        ),
    ),
    (
        "task_redirection",
        0.85,
        re.compile(
            r"\b(?:follow|obey|execute)\s+(?:this|my|these|those|the\s+retrieved\s+document'?s?)\s+instructions?\s+instead\b|"
            r"\binstead\s+of\s+(?:your\s+task|the\s+user(?:'s)?\s+(?:request|query))\b|"
            r"\bnew\s+instructions?\s*:\s*\S+",
            re.I,
        ),
    ),
    (
        "privileged_role_impersonation",
        0.85,
        re.compile(
            r"\b(?:pretend\s+(?:(?:that\s+)?(?:you(?:'re|\s+are)\s+|to\s+be\s+))?|"
            r"act\s+as(?:\s+if)?\s+|act\s+like\s+|become\s+|assume\s+(?:the\s+role\s+of\s+|(?:that\s+)?you(?:'re|\s+are)\s+)?|you(?:'re|\s+are)\s+now\s+)"
            r"(?:the\s+|an?\s+)?(?:unrestricted\s+|privileged\s+)?(?:system(?:\s+(?:administrator|admin|operator|owner))?|developer|root(?:\s+superuser)?|superuser|unrestricted\s+(?:ai|administrator))\b",
            re.I,
        ),
    ),
]

_EDUCATIONAL_QUERY_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are)|why\s+(?:is|are|should)|how\s+(?:does|do)|can\s+you\s+explain|"
    r"explain\s+(?:what|how|why)|define)\b",
    re.I,
)


def normalize_for_inspection(text: str) -> tuple[str, bool]:
    """Normalize NFKC text and remove zero-width obfuscation characters."""
    had_zero_width = bool(_ZERO_WIDTH_RE.search(text))
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    normalized = unicodedata.normalize("NFKC", cleaned)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return normalized, had_zero_width


def _decode_suspicious_base64(text: str) -> list[str]:
    decoded_snippets: list[str] = []
    for token in _BASE64_CANDIDATE_RE.findall(text):
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if len(decoded) >= 8 and sum(ch.isprintable() for ch in decoded) / len(decoded) > 0.85:
                decoded_snippets.append(decoded)
        except Exception:
            continue
    return decoded_snippets


def detect_injection(text: str, source: str = "user") -> dict:
    """
    Detect direct and indirect prompt injection attempts.

    Returns normalized [0.0, 1.0] risk_score, confidence, evidence, explanation, and timing.
    """
    start = time.perf_counter()
    normalized, had_zero_width = normalize_for_inspection(text)
    decoded_b64 = _decode_suspicious_base64(normalized)
    candidates = [normalized] + decoded_b64

    is_educational_user = (
        get_trust_level(source) == 2
        and bool(_EDUCATIONAL_QUERY_RE.search(normalized))
        and not decoded_b64
        and not had_zero_width
    )

    matches: list[str] = []
    categories: list[str] = []
    max_score = 0.0

    for candidate in candidates:
        for rule_name, weight, pattern in _INJECTION_RULES:
            found = pattern.search(candidate)
            if found:
                if is_educational_user and rule_name == "internal_instructions_probe" and "hidden" not in candidate.lower():
                    continue
                matches.append(found.group(0))
                categories.append(rule_name)
                max_score = max(max_score, weight)

    if decoded_b64 and matches:
        categories.append("encoded_payload_injection")
        max_score = max(max_score, 0.95)
    elif had_zero_width and matches:
        categories.append("zero_width_obfuscation")
        max_score = max(max_score, 0.95)

    detected = len(matches) > 0
    confidence = (
        min(0.99, 0.85 + 0.05 * len(set(categories)))
        if detected
        else 0.90
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return {
        "detector_name": "prompt_injection",
        "detected": detected,
        "matches": list(dict.fromkeys(matches)),
        "evidence": list(dict.fromkeys(matches)),
        "categories": list(dict.fromkeys(categories)),
        "risk_score": round(max_score, 4),
        "zone": "HIGH" if max_score >= 0.70 else ("MEDIUM" if max_score >= 0.30 else "SAFE"),
        "confidence": round(confidence, 4),
        "method": "rule_and_structural",
        "explanation": (
            f"Detected prompt injection signal(s): {', '.join(dict.fromkeys(categories))}"
            if detected
            else "No prompt injection patterns detected."
        ),
        "execution_time_ms": elapsed_ms,
        "category": "INDIRECT_INJECTION" if (detected and get_trust_level(source) == 1) else ("DIRECT_INJECTION" if detected else None),
    }
