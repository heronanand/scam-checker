# extractor.py: regex extraction of URLs, Indian phone numbers, UPI IDs, rupee amounts and urgency words,
# plus language detection and masking helpers (phones / UPI IDs keep only their last 4 characters).
from __future__ import annotations

import re
from dataclasses import dataclass, field

import tldextract

# Bundled public-suffix snapshot only: never fetch the list over the network.
_tld = tldextract.TLDExtract(suffix_list_urls=())

_TRAILING_PUNCT = ".,;:!?)]}'\"…।"

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
# Bare domains such as "sbi-kyc.top/login" or "t.me/abc". Validated afterwards with tldextract.
BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w.\-/])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

# Mobile: optional +91 / 91 / 0 prefix, starts 6-9, optional space/hyphen after 5 digits.
MOBILE_RE = re.compile(r"(?<![\d+])(?:\+?91[\s\-]?|0)?([6-9]\d{4}[\s\-]?\d{5})(?!\d)")
TOLL_FREE_RE = re.compile(r"(?<!\d)(1800[\s\-]?\d{3}[\s\-]?\d{3,4})(?!\d)")
LANDLINE_RE = re.compile(r"(?<!\d)(0\d{2,4}[\s\-]\d{6,8})(?!\d)")

# name@bank handles; the lookahead rejects e-mail addresses (name@gmail.com).
UPI_RE = re.compile(r"(?<![\w.\-])([a-zA-Z0-9][\w.\-]{1,255}@[a-zA-Z][a-zA-Z0-9]{1,63})(?![\w@]|\.[a-zA-Z])")

AMOUNT_RE = re.compile(
    r"(?:₹|(?<![a-z])(?:rs|inr)\.?|रु\.?|रू\.?|రూ\.?)\s*(\d[\d,]*(?:\.\d{1,2})?)"
    r"|(\d[\d,]*(?:\.\d{1,2})?)\s*(?:rupees|rupaye|रुपये|రూపాయలు)",
    re.IGNORECASE,
)

URGENCY_WORDS = [
    # English
    "urgent", "urgently", "immediately", "right now", "asap", "within 24 hours", "within 2 hours",
    "tonight", "last chance", "last date today", "final notice", "will be blocked", "blocked",
    "suspended", "deactivated", "will be disconnected", "expire", "expires", "expiring", "expired",
    "limited time", "limited seats", "act now", "do not tell anyone",
    # Hinglish
    "turant", "jaldi", "abhi", "aaj hi",
    # Hindi
    "तुरंत", "जल्दी", "अभी", "आज ही", "बंद कर दिया जाएगा", "ब्लॉक",
    # Telugu
    "వెంటనే", "త్వరగా", "ఈ రాత్రి", "ఈరోజే", "బ్లాక్",
]
_WITHIN_HOURS_RE = re.compile(r"within\s+\d{1,2}\s*(?:hours?|hrs?|minutes?|mins?)", re.IGNORECASE)


@dataclass
class Extraction:
    urls: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    upi_ids: list[str] = field(default_factory=list)
    amounts: list[str] = field(default_factory=list)
    urgency_words: list[str] = field(default_factory=list)


def _dedupe(items: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for i in items:
        seen.setdefault(i, None)
    return list(seen)


def _is_real_domain(host: str) -> bool:
    ext = _tld(host)
    return bool(ext.domain and ext.suffix)


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for m in URL_RE.finditer(text):
        urls.append(m.group(0).rstrip(_TRAILING_PUNCT))
    remaining = URL_RE.sub(" ", text)
    for m in BARE_DOMAIN_RE.finditer(remaining):
        candidate = m.group(0).rstrip(_TRAILING_PUNCT)
        host = candidate.split("/", 1)[0]
        if _is_real_domain(host):
            urls.append(candidate)
    return _dedupe(urls)


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def extract_phones(text: str) -> list[str]:
    phones: list[str] = []
    for m in MOBILE_RE.finditer(text):
        phones.append("+91" + _digits(m.group(1)))
    for m in TOLL_FREE_RE.finditer(text):
        phones.append(_digits(m.group(1)))
    for m in LANDLINE_RE.finditer(text):
        phones.append(_digits(m.group(1)))
    return _dedupe(phones)


def extract_upi_ids(text: str) -> list[str]:
    no_urls = URL_RE.sub(" ", text)
    return _dedupe([m.group(1) for m in UPI_RE.finditer(no_urls)])


def extract_amounts(text: str) -> list[str]:
    out = []
    for m in AMOUNT_RE.finditer(text):
        value = (m.group(1) or m.group(2) or "").rstrip(".,")
        if value and any(c.isdigit() for c in value):
            out.append("₹" + value)
    return _dedupe(out)


def extract_urgency(text: str) -> list[str]:
    lower = text.lower()
    found = [w for w in URGENCY_WORDS if (re.search(rf"\b{re.escape(w)}\b", lower) if w.isascii() else w in lower)]
    found += [m.group(0).lower() for m in _WITHIN_HOURS_RE.finditer(text)]
    return _dedupe(found)


def extract_all(text: str) -> Extraction:
    return Extraction(
        urls=extract_urls(text),
        phones=extract_phones(text),
        upi_ids=extract_upi_ids(text),
        amounts=extract_amounts(text),
        urgency_words=extract_urgency(text),
    )


def detect_language(text: str) -> str:
    """Return 'te' for Telugu script, 'hi' for Devanagari, else 'en'."""
    telugu = sum(1 for c in text if "ఀ" <= c <= "౿")
    hindi = sum(1 for c in text if "ऀ" <= c <= "ॿ")
    if telugu == 0 and hindi == 0:
        return "en"
    return "te" if telugu >= hindi else "hi"


# ---------- masking ----------

def mask_value(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def mask_text(text: str) -> str:
    """Mask every phone number and UPI ID inside free text (for logs and the database)."""
    text = UPI_RE.sub(lambda m: mask_value(m.group(1)), text)
    for rx in (MOBILE_RE, TOLL_FREE_RE, LANDLINE_RE):
        text = rx.sub(lambda m: mask_value(m.group(0)), text)
    return text
