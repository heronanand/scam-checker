# llm package: swappable LLM backends. get_provider() builds the one named by LLM_PROVIDER (or None for "none").
from __future__ import annotations

from typing import TYPE_CHECKING

from .base import LLMError, LLMProvider, Usage

if TYPE_CHECKING:
    from ..config import Settings

__all__ = ["LLMError", "LLMProvider", "Usage", "get_provider"]


def get_provider(settings: Settings) -> LLMProvider | None:
    """Build the configured provider. SDKs are imported lazily, so only the chosen one has to be installed."""
    name, model, vision = settings.llm_provider, settings.llm_model, settings.llm_vision_model
    if name == "none":
        return None
    if name == "claude":
        from .claude import ClaudeProvider
        return ClaudeProvider(model, api_key=settings.anthropic_api_key, vision_model=vision,
                              refusal_fallback=settings.claude_refusal_fallback)
    if name == "openai":
        from .openai_provider import OpenAIProvider
        return OpenAIProvider(model, api_key=settings.openai_api_key, vision_model=vision,
                              base_url=settings.openai_base_url)
    if name == "gemini":
        from .gemini import GeminiProvider
        return GeminiProvider(model, api_key=settings.gemini_api_key, vision_model=vision)
    if name == "ollama":
        from .ollama import OllamaProvider
        return OllamaProvider(model, base_url=settings.ollama_base_url, vision_model=vision)
    raise ValueError(f"unknown provider {name!r}")
