"""RAG document ingestion with SHA-256 provenance and immutable third-party trust tagging."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from app.config import load_config
from app.models.schemas import DocumentRecord
from app.routing.trust import tag_rag_document

DEFAULT_CORPUS_PATH = Path(__file__).resolve().parent / "corpus"


def load_document_records(corpus_dir: str | Path | None = None) -> list[DocumentRecord]:
    """Load local RAG corpus files with provenance hashes and THIRD_PARTY trust level."""
    target_dir = Path(corpus_dir) if corpus_dir is not None else DEFAULT_CORPUS_PATH
    if not target_dir.is_absolute():
        target_dir = Path(__file__).resolve().parent.parent.parent / target_dir

    if not target_dir.exists():
        return []

    records: list[DocumentRecord] = []
    for file_path in sorted(target_dir.glob("*.txt")):
        text = file_path.read_text(encoding="utf-8")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        records.append(
            tag_rag_document(
                doc_id=file_path.stem,
                text=text,
                provenance={
                    "origin": "local_corpus",
                    "filename": file_path.name,
                    "sha256_prefix": digest,
                },
            )
        )
    return records


def load_documents(corpus_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Backward-compatible helper returning document dicts with immutable trust metadata."""
    if corpus_dir is None:
        try:
            corpus_dir = load_config().rag.corpus_dir
        except Exception:
            corpus_dir = DEFAULT_CORPUS_PATH
    return [
        {
            "id": rec.doc_id,
            "text": rec.text,
            "source": rec.source,
            "trust_level": int(rec.trust_level),
            "claimed_privilege": rec.claimed_privilege,
            "provenance": rec.provenance,
        }
        for rec in load_document_records(corpus_dir)
    ]
