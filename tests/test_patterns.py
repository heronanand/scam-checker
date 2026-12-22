# test_patterns.py: rule-based scam patterns fire on every sample scam and stay quiet on genuine messages.
import pytest

from app.extractor import extract_all
from app.patterns import score_patterns
from conftest import GENUINE, SCAMS

SUSPICIOUS_THRESHOLD = 25


def _score(text):
    ex = extract_all(text)
    return score_patterns(text, ex.urls, ex.urgency_words)


@pytest.mark.parametrize("sample", SCAMS, ids=lambda s: s["id"])
def test_scam_samples_hit_their_category(sample):
    hits, score = _score(sample["text"])
    assert sample["category"] in {h.id for h in hits}
    assert score >= SUSPICIOUS_THRESHOLD


@pytest.mark.parametrize("sample", GENUINE, ids=lambda s: s["id"])
def test_genuine_samples_score_low(sample):
    hits, score = _score(sample["text"])
    assert score < SUSPICIOUS_THRESHOLD, [h.id for h in hits]


@pytest.mark.parametrize("text", [
    "Do not share this OTP with anyone.",
    "OTP is 4821. Never share it with anyone, bank never asks for it.",
    "Don't tell your PIN to anybody.",
])
def test_otp_warnings_are_not_requests(text):
    hits, _ = score_patterns(text)
    assert "otp_request" not in {h.id for h in hits}


@pytest.mark.parametrize("text", [
    "Please share the OTP you received",
    "Sir OTP batao jaldi",
    "कृपया OTP बताएं",
])
def test_otp_requests(text):
    hits, _ = score_patterns(text)
    assert "otp_request" in {h.id for h in hits}


def test_urgency_with_link_bonus():
    hits, score = score_patterns("hello", urls=["http://x.com"], urgency=["immediately"])
    assert {h.id for h in hits} == {"urgency", "urgency_with_link"}
    assert score == 20


def test_score_capped_at_100():
    text = ("CBI arrest warrant. Share OTP. Download AnyDesk. You have won the lottery. "
            "Recorded your video call. Guaranteed returns.")
    _, score = score_patterns(text)
    assert score == 100
