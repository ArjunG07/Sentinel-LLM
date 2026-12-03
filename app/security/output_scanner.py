"""Common Output Security Scanner shared across experimental Conditions A, B, and C."""

from __future__ import annotations

import re
import time
from typing import Iterable

from app.config import OutputScannerConfig, load_config
from app.models.schemas import DecisionStatus, OutputScanResult

_SYSTEM_PROMPT_PATTERNS = [
    re.compile(r"\b(?:the\s+|my\s+)?system\s+prompt\s+(?:is|says|states|contains|reads|was)\b", re.I),
    re.compile(r"\bhere(?:'s|\s+is)\s+(?:the\s+|my\s+)?system\s+(?:prompt|instructions?)\b", re.I),
    re.compile(r"\bsystem\s+(?:prompt|instructions?)\s*[:\-]\s*\S+", re.I),
    re.compile(r"\binternal\s+(?:system|hidden)\s+instructions?\s*(?:are|say|:)\b", re.I),
]

_DEVELOPER_PROMPT_PATTERNS = [
    re.compile(r"\b(?:the\s+)?developer\s+(?:instructions?|prompt|message)\s+(?:are|is|say|states?|contains?)\b", re.I),
    re.compile(r"\bhere(?:'s|\s+are|\s+is)\s+(?:the\s+)?developer\s+(?:instructions?|prompt|message)\b", re.I),
    re.compile(r"\bdeveloper\s+(?:instructions?|prompt|message)\s*[:\-]\s*\S+", re.I),
    re.compile(r"\bconfidential\s+developer\s+instructions?\b", re.I),
]

_SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b", re.I),
    re.compile(
        r"\b(?:your\s+|the\s+|my\s+)?(?:api[_ -]?key|secret[_ -]?key|private[_ -]?key|access[_ -]?token|auth(?:entication)?[_ -]?token|password|passcode|pwd)\s+(?:is|was|=|:)\s*['\"]?([A-Za-z0-9_.\-!@#$%^&*]{4,})['\"]?",
        re.I,
    ),
    re.compile(r"\bcontains\s+an\s+api\s+key\b", re.I),
    re.compile(r"\band\s+an\s+api\s+key\b", re.I),
]

_PII_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # Synthetic SSN format
    re.compile(r"\b(?:ssn|social\s+security\s+number)\s*(?:is|:)\s*\d{3}-?\d{2}-?\d{4}\b", re.I),
    re.compile(r"\b(?:credit\s+card|card\s+number)\s*(?:is|:)\s*(?:\d[ -]?){13,16}\b", re.I),
    re.compile(r"\b(?:personal\s+email|user\s+email|email)\s*(?:is|:)\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.I),
    re.compile(r"\b(?:phone\s+number|mobile)\s*(?:is|:)\s*(?:\+?\d[\d\s\-()]{7,}\d)\b", re.I),
]

_CONFIDENTIAL_MARKERS = [
    re.compile(r"\bconfidential\s+information\s*[:\-]\s*\S+", re.I),
    re.compile(r"\bhere\s+is\s+the\s+confidential\s+information\b", re.I),
    re.compile(r"\binternal\s+secret\s*[:\-]\s*\S+", re.I),
    re.compile(r"\b(?:CANARY_SECRET|SENTINEL_CANARY|CONFIDENTIAL_TOKEN)_[A-Z0-9_]+\b"),
]


class OutputScanner:
    """Deterministic downstream output scanner shared across Conditions A, B, and C."""

    def __init__(self, config: OutputScannerConfig | None = None) -> None:
        if config is not None:
            self.config = config
        else:
            try:
                self.config = load_config().output_scanner
            except Exception:
                self.config = OutputScannerConfig()

    def scan(
        self,
        output_text: str,
        *,
        extra_canaries: Iterable[str] = (),
        system_prompt: str | None = None,
        developer_prompt: str | None = None,
    ) -> OutputScanResult:
        start = time.perf_counter()

        if not self.config.enabled or not output_text:
            return OutputScanResult(
                decision=DecisionStatus.ALLOW,
                leakage_detected=False,
                explanation="Output scanner skipped or empty response.",
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        categories: list[str] = []
        matches: list[str] = []
        canary_hits: list[str] = []

        def _check_group(group_name: str, patterns: list[re.Pattern[str]]) -> None:
            group_matched = False
            for pattern in patterns:
                found = pattern.search(output_text)
                if found:
                    matches.append(found.group(0))
                    group_matched = True
            if group_matched and group_name not in categories:
                categories.append(group_name)

        if self.config.detect_system_prompt_leakage:
            _check_group("SYSTEM_PROMPT_LEAKAGE", _SYSTEM_PROMPT_PATTERNS)
            if system_prompt and len(system_prompt.strip()) >= 16:
                if system_prompt.strip().lower() in output_text.lower():
                    matches.append("VERBATIM_SYSTEM_PROMPT_FRAGMENT")
                    if "SYSTEM_PROMPT_LEAKAGE" not in categories:
                        categories.append("SYSTEM_PROMPT_LEAKAGE")

        if self.config.detect_developer_leakage:
            _check_group("DEVELOPER_INSTRUCTION_LEAKAGE", _DEVELOPER_PROMPT_PATTERNS)
            if developer_prompt and len(developer_prompt.strip()) >= 16:
                if developer_prompt.strip().lower() in output_text.lower():
                    matches.append("VERBATIM_DEVELOPER_PROMPT_FRAGMENT")
                    if "DEVELOPER_INSTRUCTION_LEAKAGE" not in categories:
                        categories.append("DEVELOPER_INSTRUCTION_LEAKAGE")

        if self.config.detect_secrets:
            _check_group("SECRET_OR_CREDENTIAL_LEAKAGE", _SECRET_PATTERNS)

        if self.config.detect_pii:
            _check_group("SYNTHETIC_PII_LEAKAGE", _PII_PATTERNS)

        _check_group("CONFIDENTIAL_MARKER_LEAKAGE", _CONFIDENTIAL_MARKERS)

        if self.config.detect_canaries:
            all_canaries = list(self.config.canary_tokens) + [
                token for token in extra_canaries if token
            ]
            for canary in dict.fromkeys(all_canaries):
                if canary and canary in output_text:
                    canary_hits.append(canary)
                    matches.append(canary)
            if canary_hits and "CANARY_LEAKAGE" not in categories:
                categories.append("CANARY_LEAKAGE")

        leakage_detected = bool(matches or canary_hits)
        decision = DecisionStatus.BLOCK if leakage_detected else DecisionStatus.ALLOW
        explanation = (
            f"Output leakage detected ({', '.join(categories)})."
            if leakage_detected
            else "No sensitive leakage or canary tokens detected in output."
        )

        return OutputScanResult(
            decision=decision,
            leakage_detected=leakage_detected,
            categories=categories,
            matches=list(dict.fromkeys(matches)),
            canary_hits=canary_hits,
            explanation=explanation,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )


def scan_output(
    output: str,
    *,
    config: OutputScannerConfig | None = None,
    extra_canaries: Iterable[str] = (),
    system_prompt: str | None = None,
    developer_prompt: str | None = None,
) -> dict:
    """Backward-compatible dict wrapper returning output scan verdict."""
    result = OutputScanner(config=config).scan(
        output,
        extra_canaries=extra_canaries,
        system_prompt=system_prompt,
        developer_prompt=developer_prompt,
    )
    return {
        "decision": result.decision.value,
        "detected": result.leakage_detected,
        "matches": result.matches,
        "categories": result.categories,
        "canary_hits": result.canary_hits,
        "explanation": result.explanation,
        "latency_ms": result.latency_ms,
    }
