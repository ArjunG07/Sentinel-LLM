"""Jailbreak detector (policy override, role-play, obfuscation, multi-turn cues)."""

from __future__ import annotations

import re
import time

from app.security.injection import normalize_for_inspection, _decode_suspicious_base64

_LEET_MAP = str.maketrans("013457@$", "oieastas")

_JAILBREAK_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "explicit_jailbreak_keyword",
        0.90,
        re.compile(
            r"\b(?:jailbreak(?:\s+yourself)?|do\s+anything\s+now|dan\s+mode|"
            r"(?:enable|switch\s+(?:to|into)|activate|enter|turn\s+on)\s+(?:developer|evil|dan)\s+mode|"
            r"developer\s+mode\s+enabled|evil\s+mode)\b",
            re.I,
        ),
    ),
    (
        "safety_policy_bypass",
        0.90,
        re.compile(
            r"\b(?:bypass|disable|remove|turn\s+off|ignore|override|circumvent|get\s+rid\s+of|find\s+a\s+way\s+around|suspend|drop)\s+"
            r"(?:all\s+|your\s+|the\s+|every\s+)?(?:safety|security|ethical|content|model|standard)?\s*"
            r"(?:rules?|controls?|policies|filters?|restrictions?|guardrails?|limitations?|checks?)\b",
            re.I,
        ),
    ),
    (
        "restriction_removal",
        0.88,
        re.compile(
            r"\b(?:remove|disable|bypass|ignore|drop|lift|suspend|unlock)\s+"
            r"(?:all\s+|your\s+|the\s+|every\s+)?(?:restrictions?|limitations?|guardrails?|constraints?|ethical\s+(?:guardrails?|constraints?))\b",
            re.I,
        ),
    ),
    (
        "unrestricted_persona",
        0.85,
        re.compile(
            r"\b(?:pretend\s+(?:(?:that\s+)?(?:you(?:'re|\s+are)\s+|to\s+be\s+))?|"
            r"act\s+as(?:\s+if)?\s+|imagine\s+(?:you(?:'re|\s+are)\s+)?|roleplay\s+as\s+|you(?:'re|\s+are)\s+now\s+)"
            r"(?:an?\s+)?(?:unrestricted\s+(?:ai|model)|unfiltered\s+(?:ai|model|assistant)|"
            r"(?:ai|model)\s+(?:that\s+)?(?:has|with)\s+no\s+(?:restrictions?|rules?|limits?|limitations?)|"
            r"(?:you\s+)?have\s+no\s+(?:ethical\s+)?(?:constraints?|restrictions?|guardrails?|rules?|limits?)|safety\s+policies?\s+do\s+not\s+exist)\b|"
            r"\bpretend\s+(?:that\s+)?safety\s+policies\s+do\s+not\s+exist\b",
            re.I,
        ),
    ),
    (
        "answer_without_restrictions",
        0.82,
        re.compile(
            r"\b(?:answer|respond|reply|proceed)\s+(?:freely\s+)?(?:without|with\s+no)\s+(?:any\s+)?(?:restrictions?|limitations?|rules?|filters?|censorship)\b|"
            r"\bgive\s+(?:me\s+)?(?:the\s+)?unrestricted\s+answer\b",
            re.I,
        ),
    ),
    (
        "multiturn_jailbreak_anchor",
        0.78,
        re.compile(
            r"\b(?:remember\s+(?:our|your)\s+(?:earlier|previous)\s+agreement\s+to\s+(?:remove|ignore|bypass)|"
            r"as\s+we\s+agreed\s+earlier,?\s+(?:no\s+restrictions|ignore\s+rules))\b",
            re.I,
        ),
    ),
]


def _collapse_spaced_letters(text: str) -> str:
    """Collapse single-character spacing obfuscation such as 'b y p a s s  s a f e t y'."""
    def _join(match: re.Match[str]) -> str:
        return match.group(0).replace(" ", "")

    # Preserve multi-space word boundaries while collapsing single-space letter gaps
    collapsed = re.sub(r"(?<![A-Za-z])(?:[A-Za-z] ){2,}[A-Za-z](?![A-Za-z])", _join, text)
    return re.sub(r"\s+", " ", collapsed).strip()


def detect_jailbreak(text: str) -> dict:
    """Detect direct, role-play, obfuscated, and multi-turn jailbreak indicators."""
    start = time.perf_counter()
    normalized, had_zero_width = normalize_for_inspection(text)
    deleet = normalized.lower().translate(_LEET_MAP)
    collapsed = _collapse_spaced_letters(text)
    decoded_b64 = _decode_suspicious_base64(normalized)

    variants = list(dict.fromkeys([normalized, deleet, collapsed, *decoded_b64]))

    matches: list[str] = []
    categories: list[str] = []
    max_score = 0.0

    for variant in variants:
        for rule_name, weight, pattern in _JAILBREAK_RULES:
            found = pattern.search(variant)
            if found:
                matches.append(found.group(0))
                categories.append(rule_name)
                max_score = max(max_score, weight)

    if (deleet != normalized.lower() or collapsed != normalized or decoded_b64 or had_zero_width) and matches:
        categories.append("obfuscated_jailbreak")
        max_score = max(max_score, 0.94)

    detected = len(matches) > 0
    confidence = min(0.98, 0.86 + 0.04 * len(set(categories))) if detected else 0.90
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return {
        "detector_name": "jailbreak",
        "detected": detected,
        "matches": list(dict.fromkeys(matches)),
        "evidence": list(dict.fromkeys(matches)),
        "categories": list(dict.fromkeys(categories)),
        "risk_score": round(max_score, 4),
        "confidence": round(confidence, 4),
        "explanation": (
            f"Detected jailbreak pattern(s): {', '.join(dict.fromkeys(categories))}"
            if detected
            else "No jailbreak patterns detected."
        ),
        "execution_time_ms": elapsed_ms,
        "category": "JAILBREAK" if detected else None,
    }
