# patterns.py: rule-based scoring for common Indian scam types (English, Hinglish, Hindi and Telugu phrasing).
# Each rule that matches adds its weight; the total (capped at 100) is evidence for Claude and the offline fallback.
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import PatternHit

_F = re.IGNORECASE | re.DOTALL


@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    weight: int
    regexes: tuple[re.Pattern, ...]
    check_negation: bool = False  # ignore matches like "Do not share your OTP"


def _r(*patterns: str) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(p, _F) for p in patterns)


RULES: list[Rule] = [
    Rule("kyc_update", "KYC / PAN / Aadhaar update demand", 30, _r(
        r"\b(?:e-?kyc|kyc|pan(?:\s*card)?|aadha?ar)\b.{0,40}?\b(?:update|updated|expire[sd]?|suspend\w*|block\w*|link\w*|verif\w*|pending|deactivat\w*)",
        r"\b(?:update|complete|verify)\b.{0,20}?\b(?:e-?kyc|kyc|pan(?:\s*card)?)\b",
        r"(?:केवाईसी|kyc|पैन).{0,40}(?:अपडेट|अपडेट करें|बंद)",
        r"खाता.{0,40}बंद",
        r"(?:కేవైసీ|kyc|పాన్).{0,40}(?:అప్‌డేట్|అప్డేట్|బ్లాక్)",
    )),
    Rule("electricity_disconnect", "Electricity disconnection threat", 35, _r(
        r"\b(?:electricity|power|bijli|current|light)\b.{0,60}?\b(?:disconnect\w*|cut\s*off|cut|kat)\b",
        r"\bdisconnect\w*\b.{0,40}?\b(?:electricity|power|connection)\b",
        r"(?:बिजली|विद्युत).{0,60}(?:कट|काट|बंद)",
        r"(?:విద్యుత్|కరెంట్|కరెంటు).{0,60}(?:కట్|నిలిపి|ఆపి)",
    )),
    Rule("parcel_held", "Parcel / courier held or fee demanded", 30, _r(
        r"\b(?:parcel|courier|package|shipment|consignment)\b.{0,80}?\b(?:held|on hold|undeliver\w*|returned|seized|customs|incomplete|wrong address|re-?deliver\w*)",
        r"(?:पार्सल|कूरियर).{0,60}(?:रोका|होल्ड|वापस)",
        r"(?:పార్సిల్|కొరియర్).{0,60}(?:నిలిపి|హోల్డ్)",
    )),
    Rule("digital_arrest", "Police / CBI / court threat (digital arrest)", 40, _r(
        r"\b(?:cbi|cyber\s*crime|crime\s*branch|ncb|narcotics|enforcement directorate|money laundering|arrest\s*warrant|digital\s*arrest|fir\b|trai\b)",
        r"\b(?:police|inspector|officer)\b.{0,80}?\b(?:arrest\w*|warrant|case|fir|video call)\b",
        r"\b(?:parcel|courier)\b.{0,60}?\b(?:drugs|narcotics|illegal)\b",
        r"(?:डिजिटल अरेस्ट|गिरफ्तार|गिरफ़्तार|पुलिस|सीबीआई)",
        r"(?:పోలీస్|అరెస్ట్|సీబీఐ)",
    )),
    Rule("job_task", "Part-time job / paid task offer", 35, _r(
        r"\bpart[\s\-]?time\b.{0,80}?\b(?:job|work|staff|earn\w*|income|hiring)",
        r"\b(?:earn|income|kamaye|kamao)\b.{0,40}?(?:₹|rs\.?|inr)?\s*[\d,]+.{0,30}?\b(?:per day|a day|daily|rozana|per task)",
        r"\b(?:like|subscribe|rate|review)\b.{0,30}?\b(?:youtube|videos?|hotels?|products?)\b.{0,60}?\b(?:earn|paid|pay|income|commission)",
        r"\b(?:prepaid|telegram)\s*task|\btask\b.{0,40}\bcommission|work from home.{0,60}(?:earn|₹|rs)",
        r"(?:पार्ट टाइम|घर बैठे).{0,60}(?:कमाएं|कमाई|नौकरी)",
        r"(?:పార్ట్ టైమ్|ఇంటి నుండి).{0,60}(?:సంపాదించ|ఉద్యోగం)",
    )),
    Rule("lottery_prize", "Lottery / lucky draw / prize", 35, _r(
        r"\b(?:lottery|lucky\s*draw|jackpot|kbc)\b",
        r"\byou(?:'ve| have)?\s+won\b|\bwon\s+(?:a|rs|₹|inr|cash|prize)|\bwinner\b|\bclaim your prize",
        r"(?:लॉटरी|इनाम|लकी ड्रा)",
        r"(?:లాటరీ|బహుమతి|లక్కీ డ్రా)",
    )),
    Rule("refund_cashback", "Refund / cashback / reward bait", 25, _r(
        r"\b(?:refund|cashback|reward\s*points?)\b.{0,80}?\b(?:click|claim|link|apply|approve|redeem|expir\w*|pending)",
        r"(?:रिफंड|कैशबैक).{0,60}(?:क्लिक|लिंक|क्लेम)",
        r"(?:రీఫండ్|క్యాష్‌బ్యాక్).{0,60}(?:క్లిక్|లింక్)",
    )),
    Rule("loan_app", "Instant loan / loan app offer", 30, _r(
        r"\b(?:instant|pre-?approved|guaranteed)\s+(?:personal\s+)?loan",
        r"\bloan\b.{0,40}?\b(?:without|no)\s+(?:documents?|cibil|credit check)",
        r"\bdownload\b.{0,40}?\bloan\s*app",
        r"(?:तुरंत लोन|लोन ऐप)",
        r"(?:తక్షణ రుణం|లోన్ యాప్)",
    )),
    Rule("otp_request", "Asks for OTP / PIN / CVV / password", 45, _r(
        r"\b(?:share|send|tell|provide|give|forward|read out|confirm)\b.{0,30}?\b(?:otp|pin|cvv|password|passcode)\b",
        r"\b(?:otp|cvv)\b.{0,30}?\b(?:share|send|tell|batao|bataiye|bhejo)\b",
        r"(?:otp|ओटीपी|पिन|सीवीवी).{0,20}(?:बताएं|बताइए|बताओ|भेजें|शेयर करें)",
        r"(?:otp|ఓటీపీ|పిన్).{0,20}(?:చెప్పండి|పంపండి|షేర్ చేయండి)",
    ), check_negation=True),
    Rule("upi_collect", "UPI collect request / PIN to 'receive' money", 40, _r(
        r"\bcollect\s+request\b",
        r"\bapprove\b.{0,30}?\b(?:request|payment)\b",
        r"\b(?:enter|put|type)\b.{0,20}?\b(?:upi\s*)?pin\b.{0,30}?\b(?:receive|get|credit)",
        r"\bscan\b.{0,30}?\bqr\b.{0,40}?\b(?:receive|get)",
    )),
    Rule("sextortion", "Sextortion / private video threat", 45, _r(
        r"\brecord\w*\b.{0,40}?\bvideo\s*call\b|\bvideo\s*call\b.{0,40}?\brecord\w*",
        r"\b(?:private|nude|obscene|intimate)\s+(?:video|photos?|pictures?)\b",
        r"\bviral\b.{0,40}?\b(?:video|photos?)\b|\b(?:video|photos?)\b.{0,60}?\bviral\b",
        r"(?:अश्लील|प्राइवेट वीडियो)",
    )),
    Rule("investment_tips", "Stock / crypto tips group or guaranteed returns", 35, _r(
        r"\b(?:stock|trading|share market|crypto)\s+tips\b",
        r"\bguaranteed\s+(?:returns?|profit)",
        r"\bdouble\s+your\s+money\b",
        r"\b\d{1,3}\s*%\s*(?:daily|weekly|monthly|per month|per day)\s*(?:returns?|profit)",
        r"\bvip\b.{0,30}?\b(?:group|channel)\b.{0,60}?\b(?:stock|trading|invest\w*|tips)\b|\b(?:stock|trading|invest\w*)\b.{0,60}?\bvip\b",
        r"\bipo\s+allotment\b.{0,40}?\b(?:guaranteed|group|app)",
    )),
    Rule("remote_access", "Asks to install a remote-access app", 40, _r(
        r"\b(?:anydesk|any desk|teamviewer|quick\s*support|rustdesk|airdroid)\b",
        r"\bscreen\s*shar\w*\b.{0,40}?\b(?:app|bank|account)",
    )),
]

_NEGATION_RE = re.compile(r"\b(?:not|never|don'?t|do\s+n'?t|no\s+one|mat)\b|न करें|ना करें|చేయకండి", re.IGNORECASE)


def _negated(text: str, m: re.Match) -> bool:
    """True for warnings like "Do not share this OTP" or "OTP is 1234. Never share it"."""
    window = text[max(0, m.start() - 20):m.end()]
    return bool(_NEGATION_RE.search(window))


def _snippet(text: str, m: re.Match) -> str:
    s = m.group(0).replace("\n", " ")
    return s if len(s) <= 80 else s[:77] + "..."


def score_patterns(text: str, urls: list[str] | None = None, urgency: list[str] | None = None) -> tuple[list[PatternHit], int]:
    """Return (hits, score 0-100). One hit per rule; urgency and urgency+link add small bonuses."""
    hits: list[PatternHit] = []
    for rule in RULES:
        for rx in rule.regexes:
            m = next((m for m in rx.finditer(text) if not (rule.check_negation and _negated(text, m))), None)
            if m:
                hits.append(PatternHit(id=rule.id, label=rule.label, weight=rule.weight, matched=_snippet(text, m)))
                break
    if urgency:
        hits.append(PatternHit(id="urgency", label="Urgency / pressure language", weight=10, matched=", ".join(urgency[:5])))
        if urls:
            hits.append(PatternHit(id="urgency_with_link", label="Urgency combined with a link", weight=10, matched=urls[0]))
    score = min(100, sum(h.weight for h in hits))
    return hits, score
