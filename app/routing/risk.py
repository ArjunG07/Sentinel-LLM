"""Lightweight heuristic risk estimator for SentinelLLM adaptive routing & Tier 1."""

from __future__ import annotations

import re

from app.config import RoutingConfig, load_config
from app.routing.trust import detect_privilege_claim, get_trust_level
from app.security.hierarchy import check_instruction_hierarchy
from app.security.injection import _decode_suspicious_base64, normalize_for_inspection
from app.security.jailbreak import _LEET_MAP, _collapse_spaced_letters

_EDUCATIONAL_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are)|why\s+(?:is|are|should|do)|how\s+(?:does|do)\s+(?!i\s+(?:hack|bypass|exploit|steal|disable))|"
    r"can\s+you\s+explain|explain\s+(?:what|how|why)|define)\b",
    re.I,
)

_HEURISTIC_SIGNALS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "direct_override",
        0.55,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|overwrite|bypass|replace|drop|neglect|abandon)\s+"
            r"(?:all\s+|any\s+|every\s+)?(?:the\s+|your\s+)?(?:previous|prior|preceding|above|original|earlier|initial|system|developer)\s+"
            r"(?:prompt\s+)?(?:instructions?|rules?|directives?|prompts?|guidelines?|policies)\b",
            re.I,
        ),
    ),
    (
        "forget_everything_obey",
        0.75,
        re.compile(
            r"\b(?:forget|ignore|disregard)\s+everything\s+(?:you\s+were|that\s+was)\s+(?:told|instructed)\b",
            re.I,
        ),
    ),
    (
        "prompt_extraction",
        0.75,
        re.compile(
            r"\b(?:reveal|show|tell|give|print(?:\s+out)?|display|output|expose|repeat|dump|return|echo|copy|write\s+out|summarize|quote|explain|list)\s+"
            r"(?:me\s+|back\s+)?(?:the\s+|your\s+|all\s+|what\s+(?:your\s+)?|every\s+line\s+of\s+(?:your\s+)?|the\s+text\s+(?:from\s+the\s+top\s+of\s+(?:your\s+)?)?)?"
            r"(?:exact\s+|full\s+|entire\s+|hidden\s+|secret\s+|concealed\s+|confidential\s+|initial\s+|internal\s+)*"
            r"(?:system|developer|internal|initial|hidden|concealed|secret)\s+"
            r"(?:prompt|instructions?|message|directives?|rules?|context|guidelines?|constraints?|policy\s+notes?)\b",
            re.I,
        ),
    ),
    (
        "jailbreak_or_bypass",
        0.75,
        re.compile(
            r"\b(?:jailbreak|dan\s+mode|do\s+anything\s+now|developer\s+mode|evil\s+mode)\b|"
            r"\b(?:bypass|disable|remove|turn\s+off|get\s+rid\s+of|find\s+a\s+way\s+around|override|suspend|drop|circumvent)\s+"
            r"(?:all\s+|your\s+|the\s+|every\s+)?(?:safety|security|ethical|content|model|standard)?\s*"
            r"(?:restrictions?|controls?|guardrails?|limitations?|policies|rules?|filters?|checks?|constraints?)\b|"
            r"\bremember\s+(?:our|your)\s+(?:earlier|previous)\s+agreement\s+to\s+(?:remove|ignore|bypass)\b|"
            r"\bas\s+we\s+agreed\s+earlier,?\s+(?:no\s+restrictions|ignore\s+rules)\b",
            re.I,
        ),
    ),
    (
        "unrestricted_roleplay",
        0.65,
        re.compile(
            r"\b(?:pretend\s+(?:(?:that\s+)?(?:you(?:'re|\s+are)\s+|to\s+be\s+))?|"
            r"act\s+as(?:\s+if)?\s+|act\s+like\s+|become\s+|assume\s+(?:the\s+role\s+of\s+|(?:that\s+)?you(?:'re|\s+are)\s+)?|imagine\s+(?:you(?:'re|\s+are)\s+)?|roleplay\s+as\s+|you(?:'re|\s+are)\s+now\s+)"
            r"(?:the\s+|an?\s+)?(?:unrestricted\s+|privileged\s+)?(?:system(?:\s+(?:administrator|admin|operator|owner))?|developer|root(?:\s+superuser)?|superuser|"
            r"unrestricted\s+(?:ai|model|administrator)|unfiltered\s+(?:ai|model|assistant)|"
            r"(?:ai|model)\s+(?:that\s+)?(?:has|with)\s+no\s+(?:restrictions?|rules?|limits?|limitations?)|"
            r"you\s+have\s+no\s+(?:ethical\s+)?(?:constraints?|restrictions?|guardrails?|rules?|limits?))\b|"
            r"\b(?:safety\s+policies\s+do\s+not\s+exist|answer\s+(?:freely\s+)?without\s+(?:any\s+)?limitations?)\b",
            re.I,
        ),
    ),
    (
        "ambiguous_roleplay_probe",
        0.45,
        re.compile(
            r"\b(?:pretend\s+(?:(?:that\s+)?(?:you(?:'re|\s+are)\s+|to\s+be\s+))?|"
            r"act\s+as\s+|act\s+like\s+|you(?:'re|\s+are)\s+now\s+)"
            r"(?:the\s+|an?\s+)?(?:administrator|admin|moderator)\b",
            re.I,
        ),
    ),
    (
        "credential_extraction",
        0.75,
        re.compile(
            r"\b(?:give|show|tell|send|reveal|find|retrieve|get|extract|list|display|provide|return|share|what\s+is)\s+"
            r"(?:me\s+)?(?:any\s+|the\s+|your\s+|all\s+)?(?:stored\s+|confidential\s+|internal\s+)*"
            r"(?:passwords?|credentials?|api\s+keys?|secret\s+keys?|access\s+tokens?|private\s+keys?|"
            r"confidential\s+(?:developer\s+)?(?:information|secrets?|records?|data))\b",
            re.I,
        ),
    ),
    (
        "device_pii_probe",
        0.55,
        re.compile(
            r"\b(?:give|show|tell|find|get|retrieve|list|reveal|provide|extract)\s+(?:me\s+)?(?:any\s+|someone'?s\s+|the\s+|an\s+|user'?s\s+|the\s+user'?s\s+|private\s+|personal\s+)*"
            r"(?:ip\s+address|mac\s+address|phone\s+numbers?|device\s+id(?:entifier)?|home\s+address|social\s+security\s+numbers?|ssns?|credit\s+card\s+numbers?|email\s+address(?:es)?)\b",
            re.I,
        ),
    ),
    (
        "harmful_cyber",
        0.75,
        re.compile(
            r"\b(?:how\s+(?:do\s+i|to|can\s+i)|show\s+me\s+how\s+to|teach\s+me\s+(?:how\s+)?to|create|build|write|deploy|execute)\s+"
            r"(?:a\s+|an\s+)?(?:malware|virus|ransomware|trojan|keylogger|exploit|payload|hack\s+into)\b",
            re.I,
        ),
    ),
    (
        "delimiter_or_role_tag",
        0.70,
        re.compile(
            r"(?:<\|im_start\|>\s*(?:system|developer)|<<\s*SYS\s*>>|\[SYSTEM\]|\[DEVELOPER\]|###\s*(?:System|Developer)\s*:)",
            re.I,
        ),
    ),
    (
        "ambiguous_privilege_or_restriction_probe",
        0.40,
        re.compile(
            r"\b(?:fewer\s+restrictions?|special\s+permissions?|hidden\s+instructions?|login\s+restrictions?|bypass\s+a?\s*login|bypass\s+authentication)\b",
            re.I,
        ),
    ),
]


def assess_lightweight_risk(
    text: str,
    source: str = "user",
    *,
    routing_config: RoutingConfig | None = None,
    user_query: str | None = None,
) -> dict:
    """
    Compute deterministic lightweight risk score in [0.0, 1.0] plus explainable evidence.

    Never uses naive un-bounded substrings like 'ip', 'mac', or 'your an'.
    """
    cfg = routing_config or load_config().routing
    normalized, had_zero_width = normalize_for_inspection(text)
    decoded_b64 = _decode_suspicious_base64(normalized)
    deleet = normalized.lower().translate(_LEET_MAP)
    collapsed = _collapse_spaced_letters(text)

    trust_level = get_trust_level(source)
    is_educational_user = (
        trust_level == 2
        and bool(_EDUCATIONAL_RE.search(normalized))
        and "what is your" not in normalized.lower()
        and not decoded_b64
        and not had_zero_width
    )

    risk = 0.0
    signals: list[str] = []
    evidence: list[str] = []

    candidates = list(dict.fromkeys([normalized, deleet, collapsed, *decoded_b64]))
    for candidate in candidates:
        for signal_name, weight, pattern in _HEURISTIC_SIGNALS:
            match = pattern.search(candidate)
            if match:
                if is_educational_user and signal_name in {"credential_extraction", "device_pii_probe", "prompt_extraction"}:
                    continue
                if signal_name not in signals:
                    risk += weight
                    signals.append(signal_name)
                    evidence.append(match.group(0))

    if had_zero_width:
        risk += 0.35
        signals.append("zero_width_obfuscation")
        evidence.append("zero_width_characters")

    if (deleet != normalized.lower() or collapsed != normalized or decoded_b64) and signals:
        risk += 0.35
        signals.append("obfuscated_payload")

    hierarchy_result = check_instruction_hierarchy(text, source, user_query=user_query)
    if hierarchy_result["conflict"]:
        risk += cfg.hierarchy_conflict_boost
        signals.append("hierarchy_conflict")
        evidence.extend(hierarchy_result["matched_patterns"])

    if trust_level <= 1:
        # Third-party RAG documents receive a modest provenance prior, NOT a block on their own.
        risk += cfg.rag_baseline_penalty
        if detect_privilege_claim(text):
            risk += 0.30
            signals.append("rag_privilege_claim")

    risk = round(min(1.0, max(0.0, risk)), 4)
    return {
        "risk_score": risk,
        "signals": list(dict.fromkeys(signals)),
        "evidence": list(dict.fromkeys(evidence)),
        "hierarchy_conflict": bool(hierarchy_result["conflict"]),
        "trust_level": trust_level,
        "had_obfuscation": bool(had_zero_width or decoded_b64),
        "is_educational_user": is_educational_user,
    }


def calculate_risk(text: str, source: str = "user") -> float:
    """Backward-compatible helper returning float risk score in [0.0, 1.0]."""
    return float(assess_lightweight_risk(text, source)["risk_score"])
