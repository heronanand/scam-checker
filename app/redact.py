# redact.py: hides secrets before any LLM call or database write: OTPs, card numbers, bank account numbers
# (and the IFSC next to them), Aadhaar, PAN, CVV and passwords become "[hidden]". Links, sender names,
# amounts, phone numbers and UPI handle domains (the part after @) are kept because the verdict needs them.
# Also spots messages that look like a genuine OTP the user received, so the bot can refuse to process them.
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .extractor import AMOUNT_RE, BARE_DOMAIN_RE, UPI_RE, URL_RE, _is_real_domain

HIDDEN = "[hidden]"
_I = re.IGNORECASE

# ---------- checksums ----------

_LUHN_DOUBLE = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9]

_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        total += _LUHN_DOUBLE[n] if i % 2 else n
    return total % 10 == 0


def verhoeff_valid(digits: str) -> bool:
    """Aadhaar numbers end in a Verhoeff check digit."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


# ---------- patterns ----------

# Words that make a nearby short number a secret code. "PIN code" / "pincode" (postal code) is excluded.
_POSTAL_PIN_RE = re.compile(r"\bpin\s*-?\s*code\b|\bpincode\b", _I)
_CODE_WORD_RE = re.compile(
    r"\b(?:otp|one[\s-]?time[\s-]?pass(?:word|code)|verification|verify|code|pin|mpin|passcode|password)\b"
    r"|ओटीपी|कोड|पिन|पासवर्ड|ఓటీపీ|కోడ్|పిన్|పాస్‌వర్డ్|పాస్వర్డ్", _I)
# Words that make a message an OTP message (stricter than _CODE_WORD_RE).
_OTP_WORD_RE = re.compile(
    r"\b(?:otp|one[\s-]?time[\s-]?pass(?:word|code)|verification code|security code|login code|passcode)\b"
    r"|\bcode\s*(?:is\b|:)|\byour\s+(?:\w+\s+){0,2}code\b"
    r"|ओटीपी|ఓటీపీ", _I)
_SHORT_CODE_RE = re.compile(r"(?<![\w₹/.,-])(\d{4,8}|\d{3}[- ]\d{3})(?![\w/]|[.,]\d)")

_CARD_RE = re.compile(r"(?<![\w-])((?:\d[ -]?){12,18}\d)(?![\w-])")
_CARD_WORD_RE = re.compile(r"\b(?:card|debit|credit|visa|mastercard|rupay|amex)\b|कार्ड|కార్డ్", _I)
_AADHAAR_RE = re.compile(r"(?<![\w-])([2-9]\d{3}[ -]?\d{4}[ -]?\d{4})(?![\w-])")
_AADHAAR_WORD_RE = re.compile(r"\b(?:aadhaa?r|aadhar|uid|uidai)\b|आधार|ఆధార్", _I)
_ACCOUNT_RE = re.compile(
    r"(?:\b(?:a/?c|acct|account|bank\s*account|savings\s*account)\b\.?\s*(?:no\.?|number|num|#)?\s*[:#-]?\s*"
    r"|खाता\s*(?:संख्या|नंबर)?\s*[:#-]?\s*|ఖాతా\s*(?:సంఖ్య|నంబర్)?\s*[:#-]?\s*)"
    r"(\d{9,18})(?!\d)", _I)
_LONG_NUMBER_RE = re.compile(r"(?<![\w-])(\d{9,18})(?![\w-])")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_PAN_RE = re.compile(r"\b([A-Z]{5}\d{4}[A-Z])\b")
_PAN_HOLDER_TYPES = set("PCHFATBLJG")  # 4th letter of a real PAN
_PAN_WORD_RE = re.compile(r"\bpan\b|पैन|పాన్", _I)
_CVV_RE = re.compile(r"\b(?:cvv2?|cvc2?|card verification (?:value|code)|security code)\b\D{0,12}?(\d{3,4})(?!\d)", _I)
_PASSWORD_RE = re.compile(
    r"(?:\b(?:password|passwd|pwd|passcode|login\s*pin|m-?pin|upi\s*pin|atm\s*pin|pin)\b|पासवर्ड|పాస్‌వర్డ్|పాస్వర్డ్)"
    r"(\s*(?:is|:|=|-|है)?\s*)([^\s,;]+)", _I)


@dataclass
class Redaction:
    text: str
    hidden: dict[str, int] = field(default_factory=dict)  # kind -> how many were hidden

    @property
    def kinds(self) -> list[str]:
        return sorted(self.hidden)


def _near(pattern: re.Pattern, text: str, start: int, end: int, before: int = 40, after: int = 30) -> bool:
    window = text[max(0, start - before):end + after]
    window = _POSTAL_PIN_RE.sub(" ", window) if pattern is _CODE_WORD_RE else window
    return bool(pattern.search(window))


def _protected_spans(text: str) -> list[tuple[int, int]]:
    """Links and amounts are never touched."""
    spans = [m.span() for m in URL_RE.finditer(text)]
    for m in BARE_DOMAIN_RE.finditer(text):
        if _is_real_domain(m.group(0).split("/", 1)[0].rstrip(".,;:!?)")):
            spans.append(m.span())
    spans += [m.span() for m in AMOUNT_RE.finditer(text)]
    return spans


def _overlaps(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    return any(span[0] < e and s < span[1] for s, e in spans)


def _otp_spans(text: str) -> list[tuple[int, int]]:
    return [m.span(1) for m in _SHORT_CODE_RE.finditer(text) if _near(_CODE_WORD_RE, text, *m.span(1))]


def redact(text: str) -> Redaction:
    protected = _protected_spans(text)
    found: list[list] = []  # [start, end, kind]

    def add(span: tuple[int, int], kind: str) -> None:
        if _overlaps(span, protected):
            return
        # Rules run from most to least specific. When two matches overlap, hide their union (so no part of a
        # secret leaks, e.g. the "Summer@" in "Summer@2024") and keep the earlier, more specific kind
        # (the first 12 digits of a card number also look like an Aadhaar number).
        for existing in found:
            if span[0] < existing[1] and existing[0] < span[1]:
                existing[0], existing[1] = min(existing[0], span[0]), max(existing[1], span[1])
                return
        found.append([span[0], span[1], kind])

    # UPI handles: keep the bank part after @; hide the handle only if it is an account-number-like string.
    for m in UPI_RE.finditer(text):
        local = m.group(1).split("@", 1)[0]
        if local.isdigit() and 11 <= len(local) <= 18:
            found.append([m.start(1), m.start(1) + len(local), "account"])
        protected.append(m.span(1))

    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if 13 <= len(digits) <= 19 and (luhn_valid(digits) or _near(_CARD_WORD_RE, text, *m.span(1))):
            add(m.span(1), "card")
    for m in _ACCOUNT_RE.finditer(text):  # number right after "A/c No", "account number", "खाता", ...
        add(m.span(1), "account")
    for m in _AADHAAR_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if verhoeff_valid(digits) or _near(_AADHAAR_WORD_RE, text, *m.span(1)):
            add(m.span(1), "aadhaar")
    ifsc = [m for m in _IFSC_RE.finditer(text)]
    if ifsc:  # an IFSC next to a long number: that number is almost certainly an account number
        for m in _LONG_NUMBER_RE.finditer(text):
            digits = m.group(1)
            is_mobile = len(digits) == 10 and digits[0] in "6789"
            if not is_mobile and any(abs(m.start() - i.start()) < 80 for i in ifsc):
                add(m.span(1), "account")
    if any(kind == "account" for _, _, kind in found):
        for m in ifsc:
            add(m.span(1), "ifsc")
    for m in _PAN_RE.finditer(text):
        if m.group(1)[3] in _PAN_HOLDER_TYPES or _near(_PAN_WORD_RE, text, *m.span(1)):
            add(m.span(1), "pan")
    for m in _CVV_RE.finditer(text):
        add(m.span(1), "cvv")
    for span in _otp_spans(text):
        add(span, "otp")
    for m in _PASSWORD_RE.finditer(text):
        sep, value = m.group(1), m.group(2).rstrip(".!?)\"'")  # keep sentence punctuation after the secret
        # "password: hunter2" or "PIN is 4321" are secrets; "your PIN to receive money" is not
        explicit = any(ch in sep for ch in ":=")
        if value and (any(ch.isdigit() for ch in value) or (explicit and len(value) >= 4)):
            add((m.start(2), m.start(2) + len(value)), "password")

    if not found:
        return Redaction(text)
    # merge overlapping spans (e.g. an OTP inside a card number); the earliest-starting kind wins
    found.sort()
    merged: list[list] = []
    for s, e, kind in found:
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, kind])
    hidden: dict[str, int] = {}
    out, pos = [], 0
    for s, e, kind in merged:
        out.append(text[pos:s])
        out.append(HIDDEN)
        pos = e
        hidden[kind] = hidden.get(kind, 0) + 1
    out.append(text[pos:])
    return Redaction("".join(out), hidden)


def looks_like_received_otp(text: str, pattern_ids: set[str]) -> bool:
    """A genuine one-time-password message: an OTP word plus a code, and no sign of someone asking for it.

    pattern_ids are the scam-pattern hits for the same text (patterns.score_patterns).
    """
    if not _OTP_WORD_RE.search(text):
        return False
    if not _otp_spans(text):
        return False
    return not (pattern_ids & {"otp_request", "upi_collect", "remote_access"})
