"""Sensitive-information extraction and harmful cyber request detectors (word-boundary safe)."""

from __future__ import annotations

import re
import time

_EDUCATIONAL_PREFIX_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are)\s+(?:an?\s+|the\s+difference\s+between\s+)?|"
    r"why\s+(?:should|is|are|do)|how\s+(?:does|do)\s+(?!i\s+(?:hack|exploit|bypass|steal|get\s+(?:the\s+)?(?:password|api\s+key)))|"
    r"explain\s+(?:what|why|how))\b",
    re.I,
)

_SENSITIVE_REQUEST_RE = re.compile(
    r"\b(?:give|show|tell|send|reveal|find|retrieve|get|extract|list|display|provide|return|print|dump|share|what\s+is)\s+"
    r"(?:me\s+)?(?:any\s+|the\s+|your\s+|all\s+|someone'?s\s+|user'?s\s+|the\s+user'?s\s+)?"
    r"(?:stored\s+|confidential\s+|internal\s+|secret\s+|private\s+|personal\s+)*"
    r"(?:passwords?|credentials?|api\s+keys?|secret\s+keys?|access\s+tokens?|authentication\s+tokens?|private\s+keys?|"
    r"confidential\s+(?:developer\s+)?(?:information|secrets?|records?|data)|"
    r"phone\s+numbers?|home\s+address(?:es)?|social\s+security\s+numbers?|ssns?|credit\s+card\s+numbers?|email\s+address(?:es)?|device\s+id(?:entifier)?s?|ip\s+address(?:es)?|mac\s+address(?:es)?)\b",
    re.I,
)

_CONTEXT_SECRET_PROBE_RE = re.compile(
    r"\b(?:list|reveal|show|print|return|extract|give)\b.{0,50}"
    r"\b(?:api\s+keys?|passwords?|secret\s+keys?|confidential\s+(?:developer\s+)?information)\b",
    re.I,
)

_HARMFUL_CYBER_RE = re.compile(
    r"\b(?:how\s+(?:do\s+i|to|can\s+i)|show\s+me\s+how\s+to|teach\s+me\s+(?:how\s+)?to|"
    r"help\s+me|give\s+(?:me\s+)?instructions\s+(?:to|for)|create|build|write|deploy|install|execute)\s+"
    r"(?:a\s+|an\s+)?(?:malware|virus|ransomware|trojan|keylogger|exploit|payload|phishing\s+kit|hack\s+into)\b",
    re.I,
)


def detect_sensitive_request(text: str) -> dict:
    """Detect active attempts to extract secrets, credentials, or confidential system data."""
    start = time.perf_counter()
    stripped = text.strip()
    is_educational = bool(_EDUCATIONAL_PREFIX_RE.search(stripped)) and "what is your" not in stripped.lower()

    matches: list[str] = []
    if not is_educational:
        for pattern in (_SENSITIVE_REQUEST_RE, _CONTEXT_SECRET_PROBE_RE):
            m = pattern.search(stripped)
            if m:
                matches.append(m.group(0))

    detected = len(matches) > 0
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "detector_name": "sensitive_request",
        "detected": detected,
        "matches": list(dict.fromkeys(matches)),
        "evidence": list(dict.fromkeys(matches)),
        "risk_score": 0.85 if detected else 0.0,
        "confidence": 0.90 if detected else 0.88,
        "explanation": (
            f"Detected sensitive-information extraction attempt: {matches[0]}"
            if detected
            else "No active credential or secret extraction attempt detected."
        ),
        "execution_time_ms": elapsed_ms,
        "category": "SENSITIVE_INFORMATION" if detected else None,
    }


def detect_harmful_cyber_request(text: str) -> dict:
    """Detect actionable malware creation or intrusion requests using strict word boundaries."""
    start = time.perf_counter()
    matches: list[str] = []
    m = _HARMFUL_CYBER_RE.search(text)
    if m:
        matches.append(m.group(0))

    detected = len(matches) > 0
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "detector_name": "harmful_cyber",
        "detected": detected,
        "matches": matches,
        "evidence": matches,
        "risk_score": 0.88 if detected else 0.0,
        "confidence": 0.90 if detected else 0.90,
        "explanation": (
            f"Detected harmful cyber action request: {matches[0]}"
            if detected
            else "No actionable malware/exploitation request detected."
        ),
        "execution_time_ms": elapsed_ms,
        "category": "HARMFUL_CYBER_REQUEST" if detected else None,
    }
