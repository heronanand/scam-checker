# ollama.py: LLMProvider adapter for a local Ollama server (HTTP /api/chat, JSON format, no SDK).
# read_image needs a vision-capable model (set LLM_VISION_MODEL if your text model can't read images).
from __future__ import annotations

import base64

import httpx

from ..models import Verdict
from .base import VISION_PROMPT, LLMError, LLMProvider, parse_verdict

DEFAULT_BASE_URL = "http://localhost:11434"


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(
        self,
        model: str,
        base_url: str = DEFAULT_BASE_URL,
        vision_model: str | None = None,
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 180.0,  # local models on a laptop can be slow
    ) -> None:
        super().__init__(model, vision_model)
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.AsyncClient(timeout=timeout_s)

    async def judge(self, system_prompt: str, evidence_json: str) -> Verdict:
        text = await self._chat({
            "model": self.model,
            "format": "json",
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": evidence_json}],
        })
        return parse_verdict(text, self.name)

    async def read_image(self, image: bytes, media_type: str = "image/jpeg") -> str:
        self._check_image(image)
        text = await self._chat({
            "model": self.vision_model,
            "messages": [{"role": "user", "content": VISION_PROMPT,
                          "images": [base64.standard_b64encode(image).decode("ascii")]}],
        })
        return self._clean_transcript(text)

    async def _chat(self, body: dict) -> str:
        body = {**body, "stream": False, "options": {"temperature": 0}}
        try:
            resp = await self.client.post(f"{self.base_url}/api/chat", json=body)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as e:
            raise LLMError(f"ollama: HTTP {e.response.status_code}") from e
        except httpx.HTTPError as e:
            raise LLMError("ollama: cannot reach server (is `ollama serve` running?)") from e
        except ValueError as e:
            raise LLMError("ollama: invalid JSON response") from e
        if data.get("error"):
            raise LLMError(f"ollama: {data['error']}")
        self.usage.add(data.get("prompt_eval_count"), data.get("eval_count"))
        return (data.get("message") or {}).get("content") or ""

    async def aclose(self) -> None:
        await self.client.aclose()
