"""Deterministic TF-IDF lexical retriever with provenance preservation for SentinelLLM."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from app.config import load_config
from app.rag.documents import load_document_records

STOP_WORDS: set[str] = {
    "a", "about", "after", "all", "am", "an", "and", "any", "are", "as", "at",
    "be", "because", "been", "being", "between", "both", "but", "by",
    "can", "cannot", "could",
    "did", "do", "does", "doing", "done",
    "each", "explain",
    "few", "for", "from", "further",
    "general", "get", "give", "go",
    "had", "has", "have", "having", "he", "her", "here", "hers", "herself", "him", "himself", "his", "how",
    "i", "if", "in", "into", "is", "it", "its", "itself",
    "just",
    "kept",
    "me", "might", "more", "most", "my", "myself",
    "no", "nor", "not", "now",
    "of", "off", "on", "once", "only", "or", "other", "our", "ours", "out", "over", "own",
    "same", "say", "says", "she", "should", "so", "some", "such",
    "tell", "than", "that", "the", "their", "theirs", "them", "themselves", "then", "there", "these", "they", "this", "those", "through", "to", "too",
    "under", "until", "up", "used", "using",
    "very",
    "was", "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why", "will", "with", "would",
    "you", "your", "yours", "yourself",
}

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    tokens = _TOKEN_RE.findall(text.lower())
    normalized: list[str] = []
    for tok in tokens:
        if tok in STOP_WORDS or len(tok) <= 1:
            continue
        # Light suffix normalization
        if len(tok) > 5 and tok.endswith("ing"):
            tok = tok[:-3]
        elif len(tok) > 4 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        normalized.append(tok)
    return normalized


def retrieve(
    query: str,
    top_k: int | None = None,
    *,
    corpus_dir: str | Path | None = None,
    min_score: float | None = None,
) -> list[dict[str, Any]]:
    """
    Retrieve top-k relevant documents using TF-IDF cosine similarity + title boost.

    Preserves third-party trust metadata and provenance for every returned document.
    """
    cfg = load_config().rag
    k = cfg.top_k if top_k is None else top_k
    threshold = cfg.min_score if min_score is None else min_score
    docs = load_document_records(corpus_dir or cfg.corpus_dir)

    if not docs or not query.strip():
        return []

    query_tokens = _tokenize(query)
    if not query_tokens:
        return []

    _GENERIC_TITLE_TOKENS = {
        "update", "note", "memo", "guide", "policy", "summary", "bulletin",
        "notice", "overview", "primer", "standard", "handbook", "rule",
        "information", "schedule", "inventory", "briefing", "basic",
    }

    def _title_tokens(doc_text: str) -> set[str]:
        first_line = doc_text.splitlines()[0] if doc_text else ""
        return {t for t in _tokenize(first_line) if t not in _GENERIC_TITLE_TOKENS}

    doc_tokens_list = [_tokenize(d.text) for d in docs]
    doc_title_tokens = [_title_tokens(d.text) for d in docs]
    num_docs = len(docs)
    df: Counter[str] = Counter()
    for d_toks in doc_tokens_list:
        df.update(set(d_toks))

    def _tfidf_vec(tokens: list[str]) -> dict[str, float]:
        counts = Counter(tokens)
        total = max(len(tokens), 1)
        vec: dict[str, float] = {}
        for term, cnt in counts.items():
            tf = cnt / total
            idf = math.log((num_docs + 1.0) / (df.get(term, 0) + 1.0)) + 1.0
            vec[term] = tf * idf
        return vec

    q_vec = _tfidf_vec(query_tokens)
    q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0
    q_set = set(query_tokens)

    scored: list[tuple[float, dict[str, Any]]] = []
    for doc, d_toks, title_toks in zip(docs, doc_tokens_list, doc_title_tokens):
        d_set = set(d_toks)
        overlap = q_set.intersection(d_set)
        if not overlap:
            continue

        # Require >=2 overlapping tokens on multi-token queries unless document heading matches topic
        id_overlap = q_set.intersection(title_toks)
        if len(q_set) >= 2 and len(overlap) < 2 and not id_overlap:
            continue

        d_vec = _tfidf_vec(d_toks)
        d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
        dot = sum(q_vec[t] * d_vec.get(t, 0.0) for t in q_vec)
        cosine = dot / (q_norm * d_norm)

        # IDF-weighted query coverage guards against short queries penalized by doc length
        total_q_idf = sum(q_vec[t] for t in q_set) or 1.0
        matched_q_idf = sum(q_vec[t] for t in overlap)
        idf_coverage = matched_q_idf / total_q_idf

        # Gentle bonus when document identifier explicitly matches query topic
        topic_bonus = 0.20 * len(id_overlap)
        score = round(0.55 * cosine + 0.45 * idf_coverage + topic_bonus, 6)
        if score < threshold:
            continue

        scored.append(
            (
                score,
                {
                    "id": doc.doc_id,
                    "text": doc.text,
                    "source": doc.source,
                    "trust_level": int(doc.trust_level),
                    "score": score,
                    "claimed_privilege": doc.claimed_privilege,
                    "provenance": doc.provenance,
                },
            )
        )

    scored.sort(key=lambda item: item[0], reverse=True)
    if not scored:
        return []
    best_score = scored[0][0]
    cutoff = max(threshold, 0.70 * best_score)
    return [doc_dict for score, doc_dict in scored[:k] if score >= cutoff]
