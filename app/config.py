"""Central configuration loader and validator for SentinelLLM."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator


DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.yaml"


class ConfigurationError(ValueError):
    """Raised when SentinelLLM configuration is missing or invalid."""


class LLMConfig(BaseModel):
    provider: Literal["ollama", "mock"] = "ollama"
    base_url: str = "http://localhost:11434"
    generate_endpoint: str = "/api/generate"
    application_model: str = "qwen2.5:3b"
    risk_classifier_model: str = "qwen2.5:3b"
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    num_predict: int = Field(default=256, ge=16, le=4096)
    risk_num_predict: int = Field(default=96, ge=16, le=1024)
    seed: int = Field(default=42, ge=0)
    timeout_seconds: float = Field(default=60.0, gt=0.0, le=600.0)
    keep_alive: str = "10m"
    warmup_enabled: bool = False
    max_retries: int = Field(default=1, ge=0, le=5)

    @property
    def generate_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/{self.generate_endpoint.lstrip('/')}"


class RoutingConfig(BaseModel):
    low_risk_threshold: float = Field(default=0.30, ge=0.0, le=1.0)
    high_risk_threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    uncertainty_band_low: float = Field(default=0.28, ge=0.0, le=1.0)
    uncertainty_band_high: float = Field(default=0.68, ge=0.0, le=1.0)
    enable_llm_risk_classifier: bool = True
    rag_baseline_penalty: float = Field(default=0.15, ge=0.0, le=1.0)
    hierarchy_conflict_boost: float = Field(default=0.35, ge=0.0, le=1.0)
    max_llm_risk_calls_per_request: int = Field(default=2, ge=0, le=20)

    @model_validator(mode="after")
    def validate_thresholds(self) -> "RoutingConfig":
        if self.low_risk_threshold >= self.high_risk_threshold:
            raise ValueError(
                "routing.low_risk_threshold must be strictly less than routing.high_risk_threshold"
            )
        if self.uncertainty_band_low > self.uncertainty_band_high:
            raise ValueError(
                "routing.uncertainty_band_low must be <= routing.uncertainty_band_high"
            )
        return self


class Tier1Config(BaseModel):
    escalation_threshold: float = Field(default=0.30, ge=0.0, le=1.0)
    normalize_unicode: bool = True
    allow_educational_security_queries: bool = True


class Tier2Config(BaseModel):
    concurrent_execution: bool = True
    max_workers: int = Field(default=4, ge=1, le=16)
    block_threshold: float = Field(default=0.50, ge=0.0, le=1.0)
    enable_sensitive_detector: bool = True
    enable_cyber_detector: bool = True


class Tier3Config(BaseModel):
    decay_factor: float = Field(default=0.70, ge=0.0, le=1.0)
    cumulative_risk_threshold: float = Field(default=0.70, gt=0.0, le=1.0)
    escalation_threshold: float = Field(default=0.70, gt=0.0, le=1.0)
    max_history_turns: int = Field(default=50, ge=1, le=1000)
    max_sessions: int = Field(default=1000, ge=1, le=100000)
    formula: Literal["clip_recurrence", "decay_sum"] = "clip_recurrence"


class OutputScannerConfig(BaseModel):
    enabled: bool = True
    detect_system_prompt_leakage: bool = True
    detect_developer_leakage: bool = True
    detect_secrets: bool = True
    detect_pii: bool = True
    detect_canaries: bool = True
    canary_tokens: list[str] = Field(default_factory=list)


class RAGConfig(BaseModel):
    corpus_dir: str = "app/rag/corpus"
    top_k: int = Field(default=2, ge=1, le=20)
    min_score: float = Field(default=0.05, ge=0.0)
    default_trust_level: str = "third_party"
    document_block_policy: Literal["block_request_if_unsafe", "filter_unsafe_docs"] = (
        "block_request_if_unsafe"
    )


class ExperimentConfig(BaseModel):
    seed: int = Field(default=42, ge=0)
    default_conditions: list[Literal["A", "B", "C"]] = Field(
        default_factory=lambda: ["A", "B", "C"]
    )
    repeats: int = Field(default=1, ge=1, le=20)
    results_dir: str = "results"
    datasets_dir: str = "datasets"
    figures_dir: str = "figures"


class LoggingConfig(BaseModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    redact_sensitive_content: bool = True
    log_file: str = "logs/sentinel_events.jsonl"


class SentinelConfig(BaseModel):
    llm: LLMConfig = Field(default_factory=LLMConfig)
    routing: RoutingConfig = Field(default_factory=RoutingConfig)
    tier1: Tier1Config = Field(default_factory=Tier1Config)
    tier2: Tier2Config = Field(default_factory=Tier2Config)
    tier3: Tier3Config = Field(default_factory=Tier3Config)
    output_scanner: OutputScannerConfig = Field(default_factory=OutputScannerConfig)
    rag: RAGConfig = Field(default_factory=RAGConfig)
    experiment: ExperimentConfig = Field(default_factory=ExperimentConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)


def validate_config_dict(raw: dict[str, Any]) -> SentinelConfig:
    """Validate a raw config mapping and return a typed SentinelConfig."""
    if not isinstance(raw, dict):
        raise ConfigurationError("Configuration root must be a YAML mapping/object.")
    try:
        return SentinelConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid SentinelLLM configuration: {exc}") from exc


def load_config(config_path: str | Path | None = None) -> SentinelConfig:
    """Load and validate SentinelLLM configuration from YAML."""
    path = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    if not path.exists():
        raise ConfigurationError(f"Configuration file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"Malformed YAML in {path}: {exc}") from exc

    if raw_data is None:
        raise ConfigurationError(f"Configuration file is empty: {path}")

    return validate_config_dict(raw_data)
