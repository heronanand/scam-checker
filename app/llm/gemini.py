# gemini.py: LLMProvider adapter for Google Gemini (google-genai SDK, JSON response mode).
from __future__ import annotations

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from ..models import Verdict
from .base import VISION_PROMPT, LLMError, LLMProvider, parse_verdict


class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        vision_model: str | None = None,
        client: genai.Client | None = None,
    ) -> None:
        super().__init__(model, vision_model)
        self.client = client or genai.Client(api_key=api_key, http_options=types.HttpOptions(
            timeout=60_000,
            # The SDK picks API "v1" for newer "AQ." keys, where most Gemini models are missing (HTTP 404).
            api_version="v1beta",
            # Retry brief "high demand" (503) and rate-limit (429) errors before falling back to the rules.
            retry_options=types.HttpRetryOptions(attempts=3),
        ))

    async def judge(self, system_prompt: str, evidence_json: str) -> Verdict:
        text = await self._generate(
            self.model,
            evidence_json,
            types.GenerateContentConfig(system_instruction=system_prompt, response_mime_type="application/json"),
        )
        return parse_verdict(text, self.name)

    async def read_image(self, image: bytes, media_type: str = "image/jpeg") -> str:
        self._check_image(image)
        contents = [types.Part.from_bytes(data=image, mime_type=media_type), VISION_PROMPT]
        return self._clean_transcript(await self._generate(self.vision_model, contents, None))

    async def _generate(self, model: str, contents, config) -> str:
        try:
            response = await self.client.aio.models.generate_content(model=model, contents=contents, config=config)
        except genai_errors.APIError as e:
            raise LLMError(f"gemini: HTTP {e.code}") from e
        except httpx.HTTPError as e:
            raise LLMError("gemini: network error") from e
        meta = response.usage_metadata
        if meta:
            # thinking tokens are billed as output
            self.usage.add(meta.prompt_token_count, (meta.candidates_token_count or 0) + (meta.thoughts_token_count or 0))
        if response.prompt_feedback and response.prompt_feedback.block_reason:
            raise LLMError(f"gemini: blocked ({response.prompt_feedback.block_reason})")
        try:
            text = response.text
        except ValueError as e:
            raise LLMError("gemini: no text in reply") from e
        if not text:
            raise LLMError("gemini: empty reply")
        return text
