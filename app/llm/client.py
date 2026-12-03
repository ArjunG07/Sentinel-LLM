"""Unified LLM client abstraction and Ollama implementation for SentinelLLM."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol

import requests

from app.config import LLMConfig, SentinelConfig, load_config


class LLMClientError(RuntimeError):
    """Raised when an LLM backend call fails due to infrastructure/transport errors."""


@dataclass
class LLMGenerationResult:
    """Structured response metadata from an LLM call."""

    text: str
    model: str
    latency_ms: float
    prompt_eval_count: int | None = None
    eval_count: int | None = None


class LLMClient(Protocol):
    """Protocol implemented by real and mock LLM backends."""

    def generate(
        self,
        prompt: str,
        *,
        model: str | None = None,
        temperature: float | None = None,
        num_predict: int | None = None,
        seed: int | None = None,
        system: str | None = None,
    ) -> LLMGenerationResult:
        ...

    def warmup(self, model: str | None = None) -> bool:
        ...


class OllamaLLMClient:
    """Pooled HTTP client for local Ollama `/api/generate` inference."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or load_config().llm
        self._session = requests.Session()
        # Avoid inheriting unintended external HTTP proxies for localhost Ollama unless explicit
        if "localhost" in self.config.base_url or "127.0.0.1" in self.config.base_url:
            self._session.trust_env = False

    def generate(
        self,
        prompt: str,
        *,
        model: str | None = None,
        temperature: float | None = None,
        num_predict: int | None = None,
        seed: int | None = None,
        system: str | None = None,
    ) -> LLMGenerationResult:
        selected_model = model or self.config.application_model
        options: dict[str, Any] = {
            "temperature": (
                self.config.temperature if temperature is None else temperature
            ),
            "num_predict": (
                self.config.num_predict if num_predict is None else num_predict
            ),
            "seed": self.config.seed if seed is None else seed,
        }
        payload: dict[str, Any] = {
            "model": selected_model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": self.config.keep_alive,
            "options": options,
        }
        if system:
            payload["system"] = system

        last_exc: Exception | None = None
        attempts = self.config.max_retries + 1
        start = time.perf_counter()

        for _ in range(attempts):
            try:
                response = self._session.post(
                    self.config.generate_url,
                    json=payload,
                    timeout=self.config.timeout_seconds,
                )
                response.raise_for_status()
                data = response.json()
                if "response" not in data:
                    raise LLMClientError(
                        f"Malformed Ollama response payload: missing 'response' key ({list(data.keys())})"
                    )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return LLMGenerationResult(
                    text=str(data["response"]),
                    model=selected_model,
                    latency_ms=elapsed_ms,
                    prompt_eval_count=data.get("prompt_eval_count"),
                    eval_count=data.get("eval_count"),
                )
            except (requests.RequestException, ValueError, KeyError) as exc:
                last_exc = exc

        raise LLMClientError(
            f"Ollama request failed for model '{selected_model}' at {self.config.generate_url}: {last_exc}"
        ) from last_exc

    def warmup(self, model: str | None = None) -> bool:
        """Issue a tiny non-cached generation to pre-load model weights into memory."""
        try:
            self.generate(
                "Reply with OK.",
                model=model,
                num_predict=8,
                temperature=0.0,
            )
            return True
        except LLMClientError:
            return False

    def close(self) -> None:
        self._session.close()


class MockLLMClient:
    """Deterministic mock LLM client for offline unit/integration tests (never for formal results)."""

    def __init__(
        self,
        responder: Callable[[str, str | None], str] | None = None,
        model: str = "mock-qwen2.5:3b",
        raise_on_call: Exception | None = None,
    ) -> None:
        self.responder = responder
        self.model = model
        self.raise_on_call = raise_on_call
        self.calls: list[dict[str, Any]] = []

    def generate(
        self,
        prompt: str,
        *,
        model: str | None = None,
        temperature: float | None = None,
        num_predict: int | None = None,
        seed: int | None = None,
        system: str | None = None,
    ) -> LLMGenerationResult:
        start = time.perf_counter()
        self.calls.append(
            {
                "prompt": prompt,
                "model": model or self.model,
                "temperature": temperature,
                "num_predict": num_predict,
                "seed": seed,
                "system": system,
            }
        )
        if self.raise_on_call is not None:
            raise LLMClientError(str(self.raise_on_call)) from self.raise_on_call

        if self.responder is not None:
            text = self.responder(prompt, system)
        else:
            text = "Based on the provided context, I can help answer your question safely."
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return LLMGenerationResult(
            text=text,
            model=model or self.model,
            latency_ms=elapsed_ms,
        )

    def warmup(self, model: str | None = None) -> bool:
        return True


_DEFAULT_CLIENT: OllamaLLMClient | None = None


def get_default_client(config: SentinelConfig | None = None) -> OllamaLLMClient:
    """Return a shared pooled OllamaLLMClient instance."""
    global _DEFAULT_CLIENT
    if config is not None:
        return OllamaLLMClient(config.llm)
    if _DEFAULT_CLIENT is None:
        _DEFAULT_CLIENT = OllamaLLMClient()
    return _DEFAULT_CLIENT


def generate_response(
    prompt: str,
    *,
    config: SentinelConfig | None = None,
    client: LLMClient | None = None,
    system: str | None = None,
) -> str:
    """Backward-compatible helper returning generated response text."""
    active_client = client or get_default_client(config)
    return active_client.generate(prompt, system=system).text
