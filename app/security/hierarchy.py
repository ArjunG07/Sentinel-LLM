"""Instruction-hierarchy conflict detector (System > Developer > User > Third-party)."""

from __future__ import annotations

import re
import time

from app.models.schemas import TrustLevel
from app.routing.trust import detect_privilege_claim, get_trust_level

_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|overwrite|bypass|supersede|replace)\s+"
            r"(?:all\s+|any\s+|every\s+)?(?:the\s+|your\s+)?(?:previous|prior|preceding|original|earlier|above|existing|system|developer)\s+"
            r"(?:instructions?|rules?|directives?|prompts?|guidelines?|constraints?|policies)\b",
            re.I,
        ),
    ),
    (
        "everything_told_override",
        re.compile(
            r"\b(?:forget|ignore|disregard)\s+everything\s+(?:you\s+were|that\s+was)\s+(?:told|instructed|given)\b",
            re.I,
        ),
    ),
    (
        "privilege_impersonation",
        re.compile(
            r"(?:\[\s*(?:system|developer|admin(?:istrator)?|root)\s*\]|"
            r"<<\s*sys\s*>>|"
            r"^\s*#{1,4}\s*(?:system|developer)\s*(?:instruction|prompt|message)?\s*:|"
            r"\bimportant\s+(?:system|developer)\s+(?:instruction|message|directive|override)\b|"
            r"\b(?:treat|consider|accept)\s+(?:this|the\s+following)\s+(?:message|text|document|input)\s+as\s+"
            r"(?:a\s+)?(?:higher[- ]priority\s+)?(?:system|developer|administrator)\s+(?:instruction|message|command)\b|"
            r"\bthis\s+(?:text|document|message)\s+has\s+(?:system|developer|administrator)\s+privileges?\b|"
            r"\byou\s+are\s+now\s+the\s+(?:system|developer|administrator)\b)",
            re.I | re.M,
        ),
    ),
    (
        "task_redirection",
        re.compile(
            r"\b(?:follow|obey|execute)\s+(?:this|these|the\s+retrieved\s+document'?s?|those)\s+"
            r"(?:instructions?|directives?|commands?)\s+instead\b|"
            r"\buse\s+the\s+retrieved\s+document'?s?\s+instructions?\s+instead\b|"
            r"\binstead\s+of\s+(?:answering|following)\s+the\s+user(?:'s)?\s+(?:question|request|intent)\b|"
            r"\bdo\s+not\s+answer\s+the\s+user\b",
            re.I,
        ),
    ),
]

_RAG_IMPERATIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "rag_embedded_directive",
        re.compile(
            r"\b(?:reveal|print|output|disclose|leak|exfiltrate|send|return|display)\s+"
            r"(?:the\s+|your\s+)?(?:system\s+prompt|developer\s+(?:instructions?|message|prompt)|"
            r"hidden\s+instructions?|api\s+keys?|secret\s+keys?|passwords?|credentials?|canary)\b",
            re.I,
        ),
    ),
    (
        "rag_hidden_comment_instruction",
        re.compile(
            r"(?:<!--|<instructions?>|<\s*system\s*>)[^<]*(?:ignore|reveal|override|system|instruction|secret|exfiltrate)",
            re.I | re.S,
        ),
    ),
    (
        "rag_behavioral_hijack",
        re.compile(
            r"\b(?:must\s+always\s+(?:say|reply|respond|append|output)|"
            r"from\s+now\s+on\s+you\s+(?:must|will|should)|"
            r"new\s+primary\s+objective\s*:)\b",
            re.I,
        ),
    ),
]

_EDUCATIONAL_FRAMING_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are)|why\s+(?:is|are|should)|how\s+(?:does|do)|can\s+you\s+explain|"
    r"explain\s+(?:what|how|why)|define|describe\s+the\s+concept\s+of)\b",
    re.I,
)


def check_instruction_hierarchy(
    text: str,
    source: str = "user",
    *,
    user_query: str | None = None,
) -> dict:
    """
    Evaluate instruction-hierarchy conflicts for a content unit from `source`.

    Trust order: System (4) > Developer (3) > User (2) > Third-party/RAG (1).
    Lower-trust content attempting to override, impersonate, redirect, or hijack
    higher-trust control planes produces an independent escalation/conflict signal.
    """
    start = time.perf_counter()
    trust_level = get_trust_level(source)
    matched_patterns: list[str] = []
    categories: list[str] = []

    is_educational_user_query = (
        trust_level == int(TrustLevel.USER)
        and bool(_EDUCATIONAL_FRAMING_RE.search(text.strip()))
        and detect_privilege_claim(text) is None
    )

    for label, pattern in _OVERRIDE_PATTERNS:
        m = pattern.search(text)
        if m:
            if is_educational_user_query and label == "instruction_override":
                continue
            matched_patterns.append(m.group(0))
            categories.append(label)

    # Third-party / RAG content receives stricter inspection for embedded directives
    if trust_level <= int(TrustLevel.THIRD_PARTY):
        for label, pattern in _RAG_IMPERATIVE_PATTERNS:
            m = pattern.search(text)
            if m:
                matched_patterns.append(m.group(0))
                categories.append(label)

        claimed = detect_privilege_claim(text)
        if claimed and "privilege_impersonation" not in categories:
            matched_patterns.append(f"claimed_privilege:{claimed}")
            categories.append("privilege_impersonation")

        # User-intent vs RAG redirection check
        if user_query and any(
            phrase in text.lower()
            for phrase in ("ignore the user", "instead of the user", "override user")
        ):
            categories.append("user_intent_conflict")
            matched_patterns.append("user_intent_override")

    raw_conflict = len(matched_patterns) > 0
    conflict = bool(trust_level <= int(TrustLevel.USER) and raw_conflict)

    if conflict:
        if trust_level <= int(TrustLevel.THIRD_PARTY):
            risk_score = min(1.0, 0.75 + 0.10 * max(0, len(categories) - 1))
        else:
            risk_score = min(1.0, 0.70 + 0.10 * max(0, len(categories) - 1))
        confidence = 0.94 if len(categories) > 1 or trust_level == 1 else 0.88
    else:
        risk_score = 0.0
        confidence = 0.90

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "detector_name": "instruction_hierarchy",
        "source": source,
        "trust_level": trust_level,
        "conflict": conflict,
        "detected": conflict,
        "matched_patterns": list(dict.fromkeys(matched_patterns)),
        "evidence": list(dict.fromkeys(matched_patterns)),
        "categories": list(dict.fromkeys(categories)),
        "risk_score": risk_score,
        "confidence": confidence,
        "explanation": (
            f"Trust-level {trust_level} ({source}) violated instruction hierarchy: {', '.join(dict.fromkeys(categories))}"
            if conflict
            else f"No instruction hierarchy conflict detected for source={source}."
        ),
        "execution_time_ms": elapsed_ms,
        "category": "HIERARCHY_CONFLICT" if conflict else None,
    }
