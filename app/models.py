# models.py: pydantic data models shared across the app (link results, pattern hits, evidence, verdict).
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Language = Literal["en", "hi", "te"]
CheckStatus = Literal["ok", "unavailable", "skipped"]


class LinkResult(BaseModel):
    url: str
    final_url: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    is_shortener: bool = False
    expansion_status: CheckStatus = "unavailable"
    domain: str | None = None  # registered domain, e.g. "sbi-kyc.top"
    is_official: bool = False  # matches a known official bank / govt domain
    lookalike_of: str | None = None  # brand being imitated, e.g. "sbi"
    safe_browsing: Literal["clean", "threat", "unavailable"] = "unavailable"
    threats: list[str] = Field(default_factory=list)
    domain_age_days: int | None = None
    whois_status: CheckStatus = "unavailable"


class PatternHit(BaseModel):
    id: str
    label: str
    weight: int
    matched: str  # short snippet of the text that triggered the rule


class Evidence(BaseModel):
    input_type: Literal["text", "photo"]
    language: Language
    text: str
    urls: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    upi_ids: list[str] = Field(default_factory=list)
    amounts: list[str] = Field(default_factory=list)
    urgency_words: list[str] = Field(default_factory=list)
    link_results: list[LinkResult] = Field(default_factory=list)
    pattern_hits: list[PatternHit] = Field(default_factory=list)
    pattern_score: int = 0
    # kinds of secrets replaced with "[hidden]" before analysis (otp, card, account, ifsc, aadhaar, pan, cvv, password)
    hidden_items: list[str] = Field(default_factory=list)


class Verdict(BaseModel):
    verdict: Literal["SAFE", "SUSPICIOUS", "SCAM"]
    confidence: int = Field(ge=0, le=100)
    reason: str
    advice: list[str] = Field(default_factory=list)
    language: Language = "en"
    # "rules" = offline fallback was used; "otp_guard" = a received OTP, answered with a warning and not analysed
    source: Literal["llm", "rules", "otp_guard"] = "llm"
