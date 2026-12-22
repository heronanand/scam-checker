# claude.py: LLMProvider adapter for Anthropic Claude (anthropic SDK, Messages API).
from __future__ import annotations

import base64

import anthropic

from ..models import Verdict
from .base import VISION_PROMPT, LLMError, LLMProvider, parse_verdict

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ClaudeProvider(LLMProvider):
    name = "claude"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        vision_model: str | None = None,
        refusal_fallback: bool = True,
        client: anthropic.AsyncAnthropic | None = None,
    ) -> None:
        super().__init__(model, vision_model)
        self.client = client or anthropic.AsyncAnthropic(api_key=api_key, timeout=60.0, max_retries=2)
        # Server-side retry on a fallback model if Claude declines (Claude API beta).
        self.refusal_fallback = refusal_fallback

    async def judge(self, system_prompt: str, evidence_json: str) -> Verdict:
        extra: dict = {"betas": [FALLBACK_BETA], "fallbacks": "default"} if self.refusal_fallback else {}
        response = await self._call(
            self.client.beta.messages.create,
            model=self.model,
            max_tokens=16000,
            system=system_prompt,
            output_config={"effort": "medium"},
            messages=[{"role": "user", "content": evidence_json}],
            **extra,
        )
        return parse_verdict(self._text(response), self.name)

    async def read_image(self, image: bytes, media_type: str = "image/jpeg") -> str:
        self._check_image(image)
        data = base64.standard_b64encode(image).decode("ascii")
        response = await self._call(
            self.client.messages.create,
            model=self.vision_model,
            max_tokens=4096,
            output_config={"effort": "low"},
            messages=[{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": media_type, "data": data}},
                {"type": "text", "text": VISION_PROMPT},
            ]}],
        )
        return self._clean_transcript(self._text(response))

    async def _call(self, create, **kwargs):
        try:
            response = await create(**kwargs)
        except anthropic.APIConnectionError as e:
            raise LLMError("claude: network error") from e
        except anthropic.APIStatusError as e:
            raise LLMError(f"claude: HTTP {e.status_code}") from e
        self.usage.add(response.usage.input_tokens, response.usage.output_tokens)
        if response.stop_reason == "refusal":
            raise LLMError("claude: request declined")
        return response

    @staticmethod
    def _text(response) -> str:
        return "".join(b.text for b in response.content if b.type == "text")

    async def aclose(self) -> None:
        await self.client.close()
