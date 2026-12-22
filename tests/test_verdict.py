# test_verdict.py: verdict flow with a fake provider (no network): LLM answer used when valid, rule-based
# fallback on LLMError or LLM_PROVIDER=none; plus reply formatting, rate limiting, storage masking and the pipeline.
import asyncio
import sqlite3

import pytest

from app.bot import RateLimiter, format_reply
from app.extractor import detect_language, extract_all
from app.llm import LLMError, LLMProvider
from app.llm.base import parse_verdict
from app.models import Evidence, LinkResult, Verdict
from app.patterns import score_patterns
from app.pipeline import Pipeline
from app.storage import Storage
from app.verdict import SYSTEM_PROMPT, get_verdict, rule_based_verdict
from conftest import GENUINE, SCAMS


def evidence_for(text, link_results=None):
    ex = extract_all(text)
    hits, score = score_patterns(text, ex.urls, ex.urgency_words)
    return Evidence(input_type="text", language=detect_language(text), text=text, urls=ex.urls, phones=ex.phones,
                    upi_ids=ex.upi_ids, amounts=ex.amounts, urgency_words=ex.urgency_words,
                    link_results=link_results or [], pattern_hits=hits, pattern_score=score)


class FakeProvider(LLMProvider):
    name = "fake"

    def __init__(self, verdict=None, error=None, image_text="", tokens=(100, 20)):
        super().__init__("fake-model")
        self.verdict, self.error, self.image_text, self.tokens = verdict, error, image_text, tokens
        self.calls = []

    async def judge(self, system_prompt, evidence_json):
        self.calls.append((system_prompt, evidence_json))
        self.usage.add(*self.tokens)
        if self.error:
            raise self.error
        return self.verdict

    async def read_image(self, image, media_type="image/jpeg"):
        if self.error:
            raise self.error
        return self.image_text


def run(coro):
    return asyncio.run(coro)


LLM_SCAM = Verdict(verdict="SCAM", confidence=92, reason="Look-alike SBI domain and urgency.",
                   advice=["Do not click the link."], language="en", source="llm")


def test_llm_verdict_used_and_gets_system_prompt_and_evidence():
    ev = evidence_for(SCAMS[0]["text"], [LinkResult(url="http://sbi-kyc-update.top/login", lookalike_of="sbi")])
    fake = FakeProvider(LLM_SCAM)
    v = run(get_verdict(fake, ev))
    assert v.verdict == "SCAM" and v.source == "llm"
    system, user = fake.calls[0]
    assert system == SYSTEM_PROMPT
    assert '"lookalike_of": "sbi"' in user and "kyc_update" in user and "untrusted" in user


def test_language_forced_to_users_language():
    ev = evidence_for(next(s["text"] for s in SCAMS if s["language"] == "te"))
    v = run(get_verdict(FakeProvider(LLM_SCAM), ev))
    assert v.language == "te"


def test_llm_error_falls_back_to_rules():
    ev = evidence_for(SCAMS[8]["text"])  # OTP request
    v = run(get_verdict(FakeProvider(error=LLMError("down")), ev))
    assert v.source == "rules" and v.verdict in ("SUSPICIOUS", "SCAM")


def test_no_provider_uses_rules():
    assert run(get_verdict(None, evidence_for(GENUINE[0]["text"]))).source == "rules"


def test_parse_verdict_tolerates_fences_and_fractions():
    v = parse_verdict('```json\n{"verdict": "scam", "confidence": 0.87, "reason": "x", "advice": "Block it."}\n```', "t")
    assert v.verdict == "SCAM" and v.confidence == 87 and v.advice == ["Block it."]


@pytest.mark.parametrize("raw", ["", "no json", "[1]", '{"verdict": "SAFE", "confidence": 150, "reason": "x"}',
                                 '{"verdict": "OK", "confidence": 50, "reason": "x"}', '{"verdict": "SAFE"}'])
def test_parse_verdict_rejects_bad_replies(raw):
    with pytest.raises(LLMError):
        parse_verdict(raw, "t")


@pytest.mark.parametrize("sample", SCAMS, ids=lambda s: s["id"])
def test_rules_never_call_scam_samples_safe(sample):
    v = rule_based_verdict(evidence_for(sample["text"]))
    assert v.verdict in ("SUSPICIOUS", "SCAM")
    assert v.language == sample["language"]


@pytest.mark.parametrize("sample", GENUINE, ids=lambda s: s["id"])
def test_rules_call_genuine_samples_safe(sample):
    assert rule_based_verdict(evidence_for(sample["text"])).verdict == "SAFE"


def test_rules_use_link_evidence():
    links = [LinkResult(url="http://x.top", domain="x.top", safe_browsing="threat", domain_age_days=5)]
    assert rule_based_verdict(evidence_for("Hello, see http://x.top", links)).verdict == "SCAM"


# ---------- pipeline ----------

def test_pipeline_counts_tokens_per_check_and_skips_links_when_offline():
    fake = FakeProvider(LLM_SCAM, tokens=(150, 25))
    pipe = Pipeline(fake, links=None)
    r1 = run(pipe.check_text("Update KYC now: http://sbi-kyc.top"))
    r2 = run(pipe.check_text("hello"))
    assert (r1.usage.input_tokens, r1.usage.output_tokens, r1.usage.calls) == (150, 25, 1)
    assert (r2.usage.input_tokens, fake.usage.input_tokens) == (150, 300)
    link = r1.evidence.link_results[0]
    assert link.expansion_status == "skipped" and link.lookalike_of == "sbi"  # local check still runs
    assert r1.total_ms >= r1.llm_ms >= 0


def test_pipeline_read_image_errors_become_none():
    assert run(Pipeline(FakeProvider(error=LLMError("x")), None).read_image(b"img", "image/jpeg")) is None
    assert run(Pipeline(None, None).read_image(b"img", "image/jpeg")) is None
    assert run(Pipeline(FakeProvider(image_text="hi"), None).read_image(b"img", "image/jpeg")) == "hi"


def test_pipeline_saves_masked_check(tmp_path):
    store = Storage(tmp_path / "c.db")
    run(Pipeline(None, None, store).check_text("Pay kbc.lottery@ybl now, call 9876543210"))
    row = sqlite3.connect(tmp_path / "c.db").execute("SELECT masked_text FROM checks").fetchone()
    assert "kbc.lottery" not in row[0] and "98765" not in row[0]


# ---------- bot helpers & storage ----------

def test_reply_format_scam_and_safe():
    scam = Verdict(verdict="SCAM", confidence=92, reason="Fake SBI link.", advice=["Don't click.", "Block it."])
    text = format_reply(scam)
    assert text.splitlines()[0] == "🚨 Verdict: SCAM (92%)"
    assert "Why: Fake SBI link." in text and "What to do: Don't click. Block it." in text
    assert text.endswith("Report it at cybercrime.gov.in or call 1930. Never share OTP, PIN or CVV.")
    safe = format_reply(Verdict(verdict="SAFE", confidence=80, reason="Bank alert.", advice=["Ok."]))
    assert safe.startswith("✅ Verdict: SAFE (80%)") and "1930" not in safe
    hi = format_reply(Verdict(verdict="SCAM", confidence=90, reason="x", advice=["y"], language="hi"))
    assert "नतीजा: SCAM" in hi and "1930" in hi


def test_rate_limiter_20_per_hour():
    rl = RateLimiter(20)
    assert all(rl.allow(1, now=t) for t in range(20))
    assert not rl.allow(1, now=100)
    assert rl.allow(2, now=100)  # other users unaffected
    assert rl.allow(1, now=3601)  # first hit has expired


def test_storage_masks_phones_and_upi(tmp_path):
    # 9876543210 is the conventional dummy number; sample files use non-dialable 98XXXXXX01-style placeholders
    ev = evidence_for("You won Rs 25,00,000! Pay fee to kbc.lottery@ybl and WhatsApp +91 98765 43210.")
    verdict = Verdict(verdict="SCAM", confidence=95, reason="Pays to kbc.lottery@ybl, call 9876543210", advice=[])
    db = tmp_path / "checks.db"
    store = Storage(db)
    store.save_check(ev, verdict)
    store.close()
    row = sqlite3.connect(db).execute("SELECT masked_text, evidence_json, verdict, reason FROM checks").fetchone()
    dump = " ".join(map(str, row))
    assert "kbc.lottery" not in dump and "9876543210" not in dump and "98765" not in dump
    assert "@ybl" in row[0] and "3210" in row[0]
    assert row[2] == "SCAM"
