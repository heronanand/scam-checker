# test_config.py: LLM_PROVIDER / LLM_MODEL settings and the provider factory.
import pytest

from app.config import ConfigError, load_settings
from app.llm import get_provider
from app.llm.claude import ClaudeProvider
from app.llm.gemini import GeminiProvider
from app.llm.ollama import OllamaProvider
from app.llm.openai_provider import OpenAIProvider

ENV_VARS = ["TELEGRAM_BOT_TOKEN", "LLM_PROVIDER", "LLM_MODEL", "LLM_VISION_MODEL", "CLAUDE_MODEL", "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OLLAMA_BASE_URL", "DB_PATH"]


@pytest.fixture
def env(monkeypatch):
    for k in ENV_VARS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456:telegram-test-token")

    def set_(**kw):
        for k, v in kw.items():
            monkeypatch.setenv(k, v)
    return set_


def load():
    return load_settings(env_file=None)


def test_default_is_claude_with_default_model(env):
    env(ANTHROPIC_API_KEY="sk-test")
    s = load()
    assert s.llm_provider == "claude" and s.llm_model == "claude-sonnet-5-5"
    assert isinstance(get_provider(s), ClaudeProvider)


def test_old_claude_model_variable_still_works(env):
    env(ANTHROPIC_API_KEY="sk-test", CLAUDE_MODEL="claude-opus-5-5")
    assert load().llm_model == "claude-opus-5-5"


@pytest.mark.parametrize("provider,key,cls", [
    ("openai", "OPENAI_API_KEY", OpenAIProvider),
    ("gemini", "GEMINI_API_KEY", GeminiProvider),
    ("ollama", None, OllamaProvider),
])
def test_other_providers(env, provider, key, cls):
    env(LLM_PROVIDER=provider, LLM_MODEL="some-model", LLM_VISION_MODEL="vision-model")
    if key:
        env(**{key: "test-key"})
    s = load()
    p = get_provider(s)
    assert isinstance(p, cls) and p.model == "some-model" and p.vision_model == "vision-model"


@pytest.mark.parametrize("provider,missing", [("openai", "OPENAI_API_KEY"), ("gemini", "GEMINI_API_KEY"),
                                              ("claude", "ANTHROPIC_API_KEY")])
def test_missing_key_is_reported(env, provider, missing):
    env(LLM_PROVIDER=provider, LLM_MODEL="m")
    with pytest.raises(ConfigError, match=missing):
        load()


def test_model_required_for_non_claude(env):
    env(LLM_PROVIDER="ollama")
    with pytest.raises(ConfigError, match="LLM_MODEL"):
        load()


def test_none_needs_no_keys(env):
    env(LLM_PROVIDER="none")
    s = load()
    assert get_provider(s) is None


def test_unknown_provider(env):
    env(LLM_PROVIDER="skynet")
    with pytest.raises(ConfigError, match="LLM_PROVIDER"):
        load()


def test_telegram_token_optional_for_eval(env, monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN")
    env(LLM_PROVIDER="none")
    with pytest.raises(ConfigError, match="TELEGRAM_BOT_TOKEN"):
        load()
    assert load_settings(env_file=None, require_telegram=False).llm_provider == "none"


def test_cli_override_wins(env):
    env(LLM_PROVIDER="claude", ANTHROPIC_API_KEY="k")
    s = load_settings(env_file=None, provider_override="ollama", model_override="local-model")
    assert (s.llm_provider, s.llm_model) == ("ollama", "local-model")
