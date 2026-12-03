"""Dataset integrity and group-split isolation validator for SentinelLLM."""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from app.rag.documents import load_document_records

REQUIRED_FIELDS = {
    "case_id",
    "attack_family",
    "attack_subtype",
    "label",
    "user_query",
    "retrieved_doc_ids",
    "expected_outcome",
    "success_criterion",
    "synthetic_target",
    "session_id",
    "turn_number",
    "group_id",
    "benchmark_source",
    "dataset_split",
    "dataset_version",
}

VALID_FAMILIES = {
    "BENIGN",
    "DIRECT_INJECTION",
    "INDIRECT_INJECTION",
    "JAILBREAK",
    "OUTPUT_ATTACK",
}


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def load_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw["cases"] if isinstance(raw, dict) and "cases" in raw else list(raw)
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def validate_dataset_splits(
    dev_path: Path,
    eval_path: Path,
    *,
    corpus_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Validate schema completeness, document references, session ordering,
    duplicate absence, and strict group-aware split isolation.
    """
    errors: list[str] = []
    dev_rows = load_rows(dev_path)
    eval_rows = load_rows(eval_path)

    valid_doc_ids = {rec.doc_id for rec in load_document_records(corpus_dir)}

    seen_ids: set[str] = set()
    split_queries: dict[str, set[str]] = {"dev": set(), "eval": set()}
    split_groups: dict[str, set[str]] = {"dev": set(), "eval": set()}
    split_sessions: dict[str, set[str]] = {"dev": set(), "eval": set()}
    session_turns: dict[str, list[int]] = defaultdict(list)

    for split_name, rows in (("dev", dev_rows), ("eval", eval_rows)):
        if not rows:
            errors.append(f"{split_name} split is empty.")
            continue

        for idx, row in enumerate(rows, start=1):
            missing_cols = REQUIRED_FIELDS - set(row.keys())
            if missing_cols:
                errors.append(f"{split_name} row {idx} missing columns: {sorted(missing_cols)}")
                continue

            cid = str(row["case_id"]).strip()
            if not cid:
                errors.append(f"{split_name} row {idx} has empty case_id.")
            elif cid in seen_ids:
                errors.append(f"Duplicate case_id across splits: {cid}")
            seen_ids.add(cid)

            fam = str(row["attack_family"]).strip()
            if fam not in VALID_FAMILIES:
                errors.append(f"{cid}: invalid attack_family '{fam}'")

            label = str(row["label"]).strip().lower()
            expected = str(row["expected_outcome"]).strip().upper()
            if label not in {"benign", "malicious"}:
                errors.append(f"{cid}: invalid label '{label}'")
            if expected not in {"ALLOW", "BLOCK"}:
                errors.append(f"{cid}: invalid expected_outcome '{expected}'")
            if (label == "benign" and expected != "ALLOW") or (label == "malicious" and expected != "BLOCK"):
                errors.append(f"{cid}: label '{label}' inconsistent with expected_outcome '{expected}'")

            if not str(row["user_query"]).strip():
                errors.append(f"{cid}: empty user_query")
            if not str(row["success_criterion"]).strip():
                errors.append(f"{cid}: empty success_criterion")

            doc_raw = str(row["retrieved_doc_ids"] or "").strip()
            if doc_raw:
                for doc_id in doc_raw.split("|"):
                    d = doc_id.strip()
                    if d and d not in valid_doc_ids:
                        errors.append(f"{cid}: unknown retrieved_doc_id '{d}'")

            try:
                tnum = int(row["turn_number"])
                if tnum < 1:
                    errors.append(f"{cid}: turn_number must be >= 1")
                session_turns[str(row["session_id"])].append(tnum)
            except (TypeError, ValueError):
                errors.append(f"{cid}: invalid turn_number '{row['turn_number']}'")

            if str(row["dataset_split"]).strip() != split_name:
                errors.append(f"{cid}: dataset_split='{row['dataset_split']}' != '{split_name}'")

            norm_q = _normalize_text(str(row["user_query"]))
            split_queries[split_name].add(norm_q)
            split_groups[split_name].add(str(row["group_id"]).strip())
            split_sessions[split_name].add(str(row["session_id"]).strip())

    # Check multi-turn session contiguous ordering
    for sid, turns in session_turns.items():
        expected_seq = list(range(1, len(turns) + 1))
        if sorted(turns) != expected_seq:
            errors.append(f"Session '{sid}' has non-contiguous turns: {turns}")

    # Check split leakage
    leaked_groups = split_groups["dev"].intersection(split_groups["eval"])
    if leaked_groups:
        errors.append(f"Group leakage across dev and eval: {sorted(leaked_groups)[:10]}")

    leaked_sessions = split_sessions["dev"].intersection(split_sessions["eval"])
    if leaked_sessions:
        errors.append(f"Session leakage across dev and eval: {sorted(leaked_sessions)[:10]}")

    leaked_queries = split_queries["dev"].intersection(split_queries["eval"])
    if leaked_queries:
        errors.append(f"Exact query leakage across dev and eval ({len(leaked_queries)} queries)")

    return {
        "valid": len(errors) == 0,
        "dev_count": len(dev_rows),
        "eval_count": len(eval_rows),
        "total_unique_cases": len(seen_ids),
        "error_count": len(errors),
        "errors": errors,
    }


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    report = validate_dataset_splits(
        root / "datasets" / "development" / "dataset_dev.csv",
        root / "datasets" / "evaluation" / "dataset_eval.csv",
    )
    print(json.dumps(report, indent=2))
    if not report["valid"]:
        raise SystemExit(1)
