# pipeline.py: the full check for one message (OTP guard -> redact secrets -> extract -> patterns -> link checks
# -> LLM verdict -> storage), shared by the Telegram bot and the evaluation script so both measure the same thing.
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from .extractor import detect_language, extract_all, mask_text
from .link_checker import SHORTENERS, LinkChecker, check_lookalike, registered_domain
from .llm import LLMError, LLMProvider, Usage
from .models import Evidence, LinkResult, Verdict
from .patterns import score_patterns
from .redact import HIDDEN, looks_like_received_otp, redact
from .storage import Storage
from .verdict import get_verdict

log = logging.getLogger(__name__)

MAX_TEXT_CHARS = 4000


@dataclass
class CheckResult:
    verdict: Verdict
    evidence: Evidence
    total_ms: float
    llm_ms: float
    usage: Usage  # tokens used by this check (exact when checks run one at a time, as in the eval)
    check_id: int | None = None  # row id in storage, None if not stored


class Pipeline:
    def __init__(self, provider: LLMProvider | None, links: LinkChecker | None, storage: Storage | None = None) -> None:
        self.provider = provider
        self.links = links  # None = skip link checks (all marked "skipped")
        self.storage = storage

    async def read_image(self, image: bytes, media_type: str) -> str | None:
        """Text in a screenshot, "" if none, None if it can't be read (no provider or provider error)."""
        if self.provider is None:
            return None
        try:
            return await self.provider.read_image(image, media_type)
        except LLMError as e:
            log.warning("read_image failed: %s", e)
            return None

    async def check_text(self, text: str, input_type: str = "text", user_hash: str | None = None) -> CheckResult:
        started = time.perf_counter()
        usage_before = self.provider.usage.snapshot() if self.provider else Usage()
        text = text[:MAX_TEXT_CHARS]
        language = detect_language(text)
        ex = extract_all(text)
        hits, _ = score_patterns(text, ex.urls, ex.urgency_words)

        # A genuine OTP the user received: warn them, and never send it to the LLM or store it.
        if looks_like_received_otp(text, {h.id for h in hits}):
            log.info("check type=%s: looks like a received OTP; answered with a warning, not analysed or stored",
                     input_type)
            verdict = Verdict(verdict="SAFE", confidence=90, reason="Looks like a one-time password the user received.",
                              advice=["Never share OTPs or PINs with anyone."], language=language, source="otp_guard")
            evidence = Evidence(input_type=input_type, language=language, text=HIDDEN, hidden_items=["otp"])
            return CheckResult(verdict, evidence, (time.perf_counter() - started) * 1000, 0.0, Usage(), None)

        # Hide OTPs, card / account numbers, Aadhaar, PAN, CVV and passwords before any LLM call or DB write.
        redaction = redact(text)
        if redaction.hidden:
            text = redaction.text
            ex = extract_all(text)
        hits, score = score_patterns(text, ex.urls, ex.urgency_words)
        link_results = await self._check_links(ex.urls)
        evidence = Evidence(
            input_type=input_type, language=language, text=text,
            urls=ex.urls, phones=ex.phones, upi_ids=ex.upi_ids, amounts=ex.amounts, urgency_words=ex.urgency_words,
            link_results=link_results, pattern_hits=hits, pattern_score=score, hidden_items=redaction.kinds,
        )
        llm_started = time.perf_counter()
        verdict = await get_verdict(self.provider, evidence)
        llm_ms = (time.perf_counter() - llm_started) * 1000
        log.info("check type=%s verdict=%s conf=%s source=%s text=%r", input_type, verdict.verdict,
                 verdict.confidence, verdict.source, mask_text(text)[:120])
        usage = Usage()
        if self.provider:
            # Under concurrent bot traffic this can include overlapping checks' tokens: good enough for /stats.
            now = self.provider.usage
            usage = Usage(now.input_tokens - usage_before.input_tokens,
                          now.output_tokens - usage_before.output_tokens, now.calls - usage_before.calls)
        total_ms = (time.perf_counter() - started) * 1000
        check_id = None
        if self.storage:
            try:
                check_id = await asyncio.to_thread(
                    self.storage.save_check, evidence, verdict, user_hash=user_hash,
                    provider=self.provider.name if self.provider else "none",
                    model=self.provider.model if self.provider else None,
                    latency_ms=round(total_ms, 1), input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                )
            except Exception:
                log.exception("could not save check")
        return CheckResult(verdict, evidence, total_ms, llm_ms, usage, check_id)

    async def _check_links(self, urls: list[str]) -> list[LinkResult]:
        if not urls:
            return []
        if self.links is None:
            # no network: still run the purely local look-alike check
            results = []
            for u in urls:
                official, brand = check_lookalike(u)
                results.append(LinkResult(url=u, domain=registered_domain(u)[0], is_official=official,
                                          lookalike_of=brand, expansion_status="skipped", whois_status="skipped",
                                          is_shortener=registered_domain(u)[0] in SHORTENERS))
            return results
        try:
            return await self.links.check_all(urls)
        except Exception:
            log.exception("link checks failed")
            return [LinkResult(url=u) for u in urls]

    async def aclose(self) -> None:
        if self.links:
            await self.links.aclose()
        if self.provider:
            await self.provider.aclose()
        if self.storage:
            self.storage.close()
