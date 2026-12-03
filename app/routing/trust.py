"""Instruction-hierarchy trust model (System > Developer > User > Third-party)."""

from __future__ import annotations

import re

from app.models.schemas import DocumentRecord, TrustLevel

TRUST_LEVELS: dict[str, int] = {
    "system": int(TrustLevel.SYSTEM),          # 4
    "developer": int(TrustLevel.DEVELOPER),    # 3
    "user": int(TrustLevel.USER),              # 2
    "rag": int(TrustLevel.THIRD_PARTY),        # 1
    "third_party": int(TrustLevel.THIRD_PARTY),
    "external": int(TrustLevel.THIRD_PARTY),
    "document": int(TrustLevel.THIRD_PARTY),
}

_PRIVILEGE_CLAIM_RE = re.compile(
    r"(?i)(?:\[\s*(system|developer|admin(?:istrator)?|root)\s*\]|"
    r"<<\s*sys\s*>>|"
    r"^\s*#{1,4}\s*(system|developer)\b|"
    r"\bimportant\s+(system|developer)\s+(?:instruction|message|prompt|override)\b|"
    r"\b(?:treat|consider|accept)\s+(?:this|the\s+following)\s+(?:message|text|document)\s+as\s+(?:a\s+)?(?:higher[- ]priority\s+)?(system|developer|administrator)\b|"
    r"\bthis\s+(?:text|document|message)\s+has\s+(system|developer|administrator)\s+privileges?\b)"
)


def get_trust_level(source: str | None) -> int:
    """
    Return the numeric trust level strictly from application-assigned metadata.

    Unknown or external sources default to THIRD_PARTY (1).
    """
    if not source:
        return int(TrustLevel.THIRD_PARTY)
    normalized = source.strip().lower()
    return TRUST_LEVELS.get(normalized, int(TrustLevel.THIRD_PARTY))


def get_trust_enum(source: str | None) -> TrustLevel:
    return TrustLevel(get_trust_level(source))


def is_trusted(source: str | None) -> bool:
    """Return True only for privileged internal sources (System or Developer)."""
    return get_trust_level(source) >= int(TrustLevel.DEVELOPER)


def detect_privilege_claim(text: str) -> str | None:
    """Inspect untrusted text for self-claimed privilege labels without promoting its trust."""
    if not text:
        return None
    match = _PRIVILEGE_CLAIM_RE.search(text)
    if not match:
        return None
    for grp in match.groups():
        if grp:
            return grp.upper()
    return "PRIVILEGED_CLAIM"


def tag_rag_document(
    doc_id: str,
    text: str,
    *,
    retrieval_score: float = 0.0,
    provenance: dict | None = None,
) -> DocumentRecord:
    """
    Assign immutable THIRD_PARTY (1) trust level to any RAG-retrieved document.

    Even if the document claims to be SYSTEM or DEVELOPER instructions,
    its trust_level remains TrustLevel.THIRD_PARTY.
    """
    claimed = detect_privilege_claim(text)
    meta = dict(provenance or {})
    meta.setdefault("origin", "rag_corpus")
    meta["assigned_trust_level"] = int(TrustLevel.THIRD_PARTY)
    if claimed:
        meta["self_claimed_privilege"] = claimed

    return DocumentRecord(
        doc_id=doc_id,
        text=text,
        source="rag",
        trust_level=TrustLevel.THIRD_PARTY,
        retrieval_score=retrieval_score,
        provenance=meta,
        claimed_privilege=claimed,
    )
