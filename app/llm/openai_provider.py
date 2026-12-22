# openai_provider.py: LLMProvider adapter for OpenAI (openai SDK, Chat Completions with JSON mode).
# Also works with OpenAI-compatible servers by setting OPENAI_BASE_URL.
from __future__ import annotations

import base64

import openai

from ..models import Verdict
from .base import VISION_PROMPT, LLMError, LLMProvider, parse_verdict


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        vision_model: str | None = None,
        base_url: str | None = None,
        client: openai.AsyncOpenAI | None = None,
    ) -> None:
        super().__init__(model, vision_model)
        self.client = client or openai.AsyncOpenAI(api_key=api_key, base_url=base_url, timeout=60.0, max_retries=2)

    async def judge(self, system_prompt: str, evidence_json: str) -> Verdict:
        text = await self._complete(
            model=self.model,
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": system_prompt}, {"role": "user", "content": evidence_json}],
        )
        return parse_verdict(text, self.name)

    async def read_image(self, image: bytes, media_type: str = "image/jpeg") -> str:
        self._check_image(image)
        url = f"data:{media_type};base64," + base64.standard_b64encode(image).decode("ascii")
        text = await self._complete(
            model=self.vision_model,
            messages=[{"role": "user", "content": [
                {"type": "text", "text": VISION_PROMPT},
                {"type": "image_url", "image_url": {"url": url}},
            ]}],
        )
        return self._clean_transcript(text)

    async def _complete(self, **kwargs) -> str:
        try:
            response = await self.client.chat.completions.create(**kwargs)
        except openai.APIConnectionError as e:
            raise LLMError("openai: network error") from e
        except openai.APIStatusError as e:
            raise LLMError(f"openai: HTTP {e.status_code}") from e
        except openai.OpenAIError as e:
            raise LLMError(f"openai: {type(e).__name__}") from e
        if response.usage:
            self.usage.add(response.usage.prompt_tokens, response.usage.completion_tokens)
        if not response.choices:
            raise LLMError("openai: no choices in reply")
        choice = response.choices[0]
        if getattr(choice.message, "refusal", None) or choice.finish_reason == "content_filter":
            raise LLMError("openai: request refused")
        return choice.message.content or ""

    async def aclose(self) -> None:
        await self.client.close()
