# test_llm_adapters.py: each LLM adapter against a mocked HTTP layer (no real network). Checks the request each
# SDK sends, that replies become the shared Verdict, token counting, and that every failure raises LLMError.
import asyncio
import base64
import json

import anthropic
import httpx
import httpx2
import openai
import pytest
from google import genai
from google.genai import types

from app.llm import LLMError
from app.llm.claude import FALLBACK_BETA, ClaudeProvider
from app.llm.gemini import GeminiProvider
from app.llm.ollama import OllamaProvider
from app.llm.openai_provider import OpenAIProvider

VERDICT = {"verdict": "SCAM", "confidence": 91, "reason": "Look-alike SBI domain.", "advice": ["Don't click."],
           "language": "en"}
VERDICT_JSON = json.dumps(VERDICT)
IMAGE = b"\x89PNG fake image bytes"


def run(coro):
    return asyncio.run(coro)


class Recorder:
    """Mock transport handler: records requests and replies with a canned response (or raises)."""

    def __init__(self, httpx_mod, status=200, body=None, raise_exc=None):
        self.httpx, self.status, self.body, self.raise_exc = httpx_mod, status, body, raise_exc
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if self.raise_exc:
            raise self.raise_exc
        return self.httpx.Response(self.status, json=self.body)

    @property
    def json(self):
        return json.loads(self.requests[-1].content)


# ---------------- Claude (anthropic SDK, httpx2) ----------------

def claude_message(text, stop_reason="end_turn"):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
            "content": [{"type": "text", "text": text}], "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 120, "output_tokens": 30}}


def claude(handler, **kw):
    client = anthropic.AsyncAnthropic(api_key="test-key", max_retries=0,
                                      http_client=anthropic.DefaultAsyncHttpxClient(transport=httpx2.MockTransport(handler)))
    return ClaudeProvider("claude-sonnet-5-5", client=client, **kw)


def test_claude_judge_request_and_parse():
    rec = Recorder(httpx2, body=claude_message(VERDICT_JSON))
    p = claude(rec)
    v = run(p.judge("SYSTEM", "EVIDENCE"))
    assert v.verdict == "SCAM" and v.confidence == 91 and v.source == "llm"
    body = rec.json
    assert body["model"] == "claude-sonnet-5-5" and body["system"] == "SYSTEM"
    assert body["messages"] == [{"role": "user", "content": "EVIDENCE"}]
    assert body["fallbacks"] == "default"
    assert FALLBACK_BETA in rec.requests[-1].headers.get("anthropic-beta", "")
    assert (p.usage.input_tokens, p.usage.output_tokens, p.usage.calls) == (120, 30, 1)


def test_claude_fallback_can_be_disabled():
    rec = Recorder(httpx2, body=claude_message(VERDICT_JSON))
    run(claude(rec, refusal_fallback=False).judge("S", "E"))
    assert "fallbacks" not in rec.json


def test_claude_read_image():
    rec = Recorder(httpx2, body=claude_message("Your KYC expires today"))
    text = run(claude(rec).read_image(IMAGE, "image/png"))
    assert text == "Your KYC expires today"
    img = rec.json["messages"][0]["content"][0]
    assert img["source"] == {"type": "base64", "media_type": "image/png", "data": base64.b64encode(IMAGE).decode()}


def test_claude_no_text_image():
    assert run(claude(Recorder(httpx2, body=claude_message("NO_TEXT"))).read_image(IMAGE)) == ""


@pytest.mark.parametrize("rec", [
    Recorder(httpx2, body=claude_message(VERDICT_JSON, stop_reason="refusal")),
    Recorder(httpx2, status=500, body={"type": "error", "error": {"type": "api_error", "message": "boom"}}),
    Recorder(httpx2, status=429, body={"type": "error", "error": {"type": "rate_limit_error", "message": "slow"}}),
    Recorder(httpx2, raise_exc=httpx2.ConnectError("down")),
    Recorder(httpx2, body=claude_message("I think it is a scam")),
    Recorder(httpx2, body=claude_message('{"verdict": "MAYBE", "confidence": 50, "reason": "x"}')),
], ids=["refusal", "500", "429", "network", "not-json", "bad-verdict"])
def test_claude_failures_raise_llm_error(rec):
    with pytest.raises(LLMError):
        run(claude(rec).judge("S", "E"))


# ---------------- OpenAI (openai SDK, httpx2) ----------------

def openai_completion(content, refusal=None, finish="stop"):
    return {"id": "c1", "object": "chat.completion", "created": 0, "model": "test-model",
            "choices": [{"index": 0, "finish_reason": finish,
                         "message": {"role": "assistant", "content": content, "refusal": refusal}}],
            "usage": {"prompt_tokens": 200, "completion_tokens": 40, "total_tokens": 240}}


def oai(handler):
    client = openai.AsyncOpenAI(api_key="test-key", max_retries=0,
                                http_client=openai.DefaultAsyncHttpxClient(transport=httpx2.MockTransport(handler)))
    return OpenAIProvider("test-model", client=client)


def test_openai_judge_request_and_parse():
    rec = Recorder(httpx2, body=openai_completion("```json\n" + VERDICT_JSON + "\n```"))
    p = oai(rec)
    v = run(p.judge("SYSTEM", "EVIDENCE"))
    assert v.verdict == "SCAM"
    body = rec.json
    assert rec.requests[-1].url.path.endswith("/chat/completions")
    assert body["response_format"] == {"type": "json_object"}
    assert body["messages"] == [{"role": "system", "content": "SYSTEM"}, {"role": "user", "content": "EVIDENCE"}]
    assert (p.usage.input_tokens, p.usage.output_tokens) == (200, 40)


def test_openai_read_image():
    rec = Recorder(httpx2, body=openai_completion("Parcel held, pay Rs 25"))
    assert run(oai(rec).read_image(IMAGE)) == "Parcel held, pay Rs 25"
    part = rec.json["messages"][0]["content"][1]
    assert part["image_url"]["url"].startswith("data:image/jpeg;base64,")


@pytest.mark.parametrize("rec", [
    Recorder(httpx2, body=openai_completion(None, refusal="I can't help with that.")),
    Recorder(httpx2, body=openai_completion("", finish="content_filter")),
    Recorder(httpx2, status=401, body={"error": {"message": "bad key", "type": "invalid_request_error"}}),
    Recorder(httpx2, status=503, body={"error": {"message": "overloaded"}}),
    Recorder(httpx2, raise_exc=httpx2.ReadTimeout("slow")),
    Recorder(httpx2, body=openai_completion("[1, 2, 3]")),
], ids=["refusal", "content-filter", "401", "503", "timeout", "not-object"])
def test_openai_failures_raise_llm_error(rec):
    with pytest.raises(LLMError):
        run(oai(rec).judge("S", "E"))


# ---------------- Gemini (google-genai SDK, httpx) ----------------

def gemini_response(text, usage=True):
    body = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}]}
    if usage:
        body["usageMetadata"] = {"promptTokenCount": 300, "candidatesTokenCount": 50, "thoughtsTokenCount": 25}
    return body


def gem(handler):
    client = genai.Client(api_key="test-key", http_options=types.HttpOptions(
        httpx_async_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        retry_options=types.HttpRetryOptions(attempts=1)))
    return GeminiProvider("test-gemini-model", client=client)


def test_gemini_judge_request_and_parse():
    rec = Recorder(httpx, body=gemini_response(VERDICT_JSON))
    p = gem(rec)
    v = run(p.judge("SYSTEM", "EVIDENCE"))
    assert v.verdict == "SCAM" and v.reason == VERDICT["reason"]
    assert "test-gemini-model:generateContent" in str(rec.requests[-1].url)
    body = rec.json
    assert body["systemInstruction"]["parts"][0]["text"] == "SYSTEM"
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["contents"][0]["parts"][0]["text"] == "EVIDENCE"
    assert (p.usage.input_tokens, p.usage.output_tokens) == (300, 75)  # thinking tokens count as output


def test_gemini_read_image():
    rec = Recorder(httpx, body=gemini_response("NO_TEXT"))
    assert run(gem(rec).read_image(IMAGE, "image/png")) == ""
    parts = rec.json["contents"][0]["parts"]
    inline = parts[0]["inlineData"]
    assert inline.get("mimeType", inline.get("mime_type")) == "image/png"
    assert inline["data"] == base64.b64encode(IMAGE).decode()


@pytest.mark.parametrize("rec", [
    Recorder(httpx, body={"promptFeedback": {"blockReason": "SAFETY"}}),
    Recorder(httpx, status=400, body={"error": {"code": 400, "message": "bad", "status": "INVALID_ARGUMENT"}}),
    Recorder(httpx, status=500, body={"error": {"code": 500, "message": "boom", "status": "INTERNAL"}}),
    Recorder(httpx, raise_exc=httpx.ConnectError("down")),
    Recorder(httpx, body=gemini_response("not json at all")),
], ids=["blocked", "400", "500", "network", "not-json"])
def test_gemini_failures_raise_llm_error(rec):
    with pytest.raises(LLMError):
        run(gem(rec).judge("S", "E"))


# ---------------- Ollama (local HTTP API, httpx) ----------------

def ollama_reply(content):
    return {"model": "llama-test", "message": {"role": "assistant", "content": content}, "done": True,
            "prompt_eval_count": 400, "eval_count": 60}


def oll(handler):
    return OllamaProvider("llama-test", base_url="http://ollama.local:11434/",
                          vision_model="vision-test", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def test_ollama_judge_request_and_parse():
    rec = Recorder(httpx, body=ollama_reply(VERDICT_JSON))
    p = oll(rec)
    v = run(p.judge("SYSTEM", "EVIDENCE"))
    assert v.verdict == "SCAM"
    assert str(rec.requests[-1].url) == "http://ollama.local:11434/api/chat"
    body = rec.json
    assert body["model"] == "llama-test" and body["format"] == "json" and body["stream"] is False
    assert body["messages"][0] == {"role": "system", "content": "SYSTEM"}
    assert (p.usage.input_tokens, p.usage.output_tokens) == (400, 60)


def test_ollama_read_image_uses_vision_model():
    rec = Recorder(httpx, body=ollama_reply("Your account is blocked"))
    assert run(oll(rec).read_image(IMAGE)) == "Your account is blocked"
    body = rec.json
    assert body["model"] == "vision-test"
    assert body["messages"][0]["images"] == [base64.b64encode(IMAGE).decode()]


@pytest.mark.parametrize("rec", [
    Recorder(httpx, raise_exc=httpx.ConnectError("connection refused")),
    Recorder(httpx, status=404, body={"error": "model 'llama-test' not found"}),
    Recorder(httpx, body={"error": "out of memory"}),
    Recorder(httpx, body=ollama_reply("")),
], ids=["not-running", "404", "error-field", "empty"])
def test_ollama_failures_raise_llm_error(rec):
    with pytest.raises(LLMError):
        run(oll(rec).judge("S", "E"))


def test_oversized_image_rejected_without_network():
    rec = Recorder(httpx, body=ollama_reply("x"))
    with pytest.raises(LLMError):
        run(oll(rec).read_image(b"0" * (5 * 1024 * 1024 + 1)))
    assert rec.requests == []
