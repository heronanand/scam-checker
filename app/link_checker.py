# link_checker.py: checks each URL found in a message. Expands redirects (httpx, HEAD then GET, max 5 hops,
# 5s timeout, no JavaScript), looks it up in Google Safe Browsing v4, gets domain age from WHOIS, and flags
# look-alike domains of Indian banks / govt sites. Any failed check is marked "unavailable"; nothing raises.
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlsplit

import httpx
import tldextract

from .models import LinkResult

log = logging.getLogger(__name__)

_tld = tldextract.TLDExtract(suffix_list_urls=())

MAX_HOPS = 5
TIMEOUT_S = 5.0
WHOIS_TIMEOUT_S = 10.0
USER_AGENT = "Mozilla/5.0 (compatible; scam-checker/1.0; +link-safety-check)"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "rebrand.ly", "s.id", "v.gd", "t.ly", "bitly.com", "shorturl.gg", "surl.li", "qrco.de",
}

# brand -> official registered domains (anything else that uses the brand name is a look-alike)
OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "onlinesbi.com", "sbicard.com", "yonosbi.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcbank.bank.in", "hdfclife.com", "hdfcergo.com"},
    "icici": {"icicibank.com", "icici.bank.in", "icicidirect.com", "iciciprulife.com", "icicilombard.com"},
    "axis": {"axisbank.com", "axis.bank.in", "axisdirect.in"},
    "npci": {"npci.org.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "indiapost": {"indiapost.gov.in", "ippbonline.com"},
    "uidai": {"uidai.gov.in"},
}
_ALL_OFFICIAL = {d for ds in OFFICIAL_DOMAINS.values() for d in ds}
_BRAND_LABELS = {b: {d.split(".")[0] for d in ds} | {b} for b, ds in OFFICIAL_DOMAINS.items()}

Resolver = Callable[[str], Awaitable[list[str]]]
WhoisFunc = Callable[[str], Any]


def normalize_url(url: str) -> str:
    return url if url.lower().startswith(("http://", "https://")) else "http://" + url


def registered_domain(url: str) -> tuple[str | None, tldextract.ExtractResult | None]:
    host = urlsplit(normalize_url(url)).hostname
    if not host:
        return None, None
    ext = _tld(host)
    if not (ext.domain and ext.suffix):
        return host, ext
    return f"{ext.domain}.{ext.suffix}", ext


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def check_lookalike(url: str) -> tuple[bool, str | None]:
    """Return (is_official, brand_imitated). Flags brand names used on non-official domains and 1-letter typos."""
    reg, ext = registered_domain(url)
    if not reg or ext is None:
        return False, None
    if reg in _ALL_OFFICIAL or ext.suffix == "sbi":
        return True, None
    if ext.suffix.endswith("gov.in") or ext.suffix == "nic.in":
        return True, None  # government-registered space; cannot be bought by the public
    tokens = [t for t in _split_tokens(f"{ext.subdomain}.{ext.domain}") if t]
    for brand, labels in _BRAND_LABELS.items():
        for tok in tokens:
            for label in labels:
                if tok == label or tok.startswith(label) or (len(label) >= 5 and label in tok):
                    return False, brand
                if len(label) >= 5 and len(tok) >= 5 and _edit_distance(tok, label) == 1:
                    return False, brand
    return False, None


def _split_tokens(s: str) -> list[str]:
    return re.split(r"[.\-_\d]+", s.lower())


async def default_resolver(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [i[4][0] for i in infos]


async def _is_public_host(host: str, resolver: Resolver) -> bool:
    """Refuse to fetch internal addresses (SSRF guard): every resolved IP must be public."""
    try:
        ips = [host] if _looks_like_ip(host) else await resolver(host)
        return bool(ips) and all(ipaddress.ip_address(ip).is_global for ip in ips)
    except Exception:
        return False


def _looks_like_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class LinkChecker:
    def __init__(
        self,
        safe_browsing_key: str | None,
        client: httpx.AsyncClient | None = None,
        resolver: Resolver = default_resolver,
        whois_func: WhoisFunc | None = None,
    ) -> None:
        self.safe_browsing_key = safe_browsing_key
        self.client = client or httpx.AsyncClient(timeout=TIMEOUT_S, follow_redirects=False, headers={"User-Agent": USER_AGENT})
        self.resolver = resolver
        self.whois_func = whois_func or _python_whois
        self._whois_cache: dict[str, int | None] = {}

    async def aclose(self) -> None:
        await self.client.aclose()

    async def check_all(self, urls: list[str]) -> list[LinkResult]:
        results = await asyncio.gather(*(self._check_one(u) for u in urls[:5]), return_exceptions=True)
        out: list[LinkResult] = []
        for url, r in zip(urls, results):
            if isinstance(r, BaseException):
                log.warning("link check crashed: %s", type(r).__name__)
                out.append(LinkResult(url=url))
            else:
                out.append(r)
        await self._safe_browsing(out)
        return out

    async def _check_one(self, url: str) -> LinkResult:
        res = LinkResult(url=url)
        reg, _ = registered_domain(url)
        res.is_shortener = reg in SHORTENERS if reg else False
        await self.expand(res)
        target = res.final_url or url
        res.domain, _ = registered_domain(target)
        res.is_official, res.lookalike_of = check_lookalike(target)
        if not res.lookalike_of and target != url:
            _, res.lookalike_of = check_lookalike(url)
        if res.domain:
            res.domain_age_days, res.whois_status = await self.domain_age(res.domain)
        return res

    async def expand(self, res: LinkResult) -> None:
        """Follow redirects manually (HEAD, falling back to GET) without downloading bodies or running JS."""
        current = normalize_url(res.url)
        chain = [current]
        try:
            for _ in range(MAX_HOPS):
                host = urlsplit(current).hostname or ""
                if not await _is_public_host(host, self.resolver):
                    res.expansion_status = "skipped"
                    res.final_url = current
                    res.redirect_chain = chain
                    return
                resp = await self._request(current)
                if resp.is_redirect and resp.headers.get("location"):
                    current = urljoin(current, resp.headers["location"])
                    chain.append(current)
                    continue
                break
            res.final_url = current
            res.redirect_chain = chain
            res.expansion_status = "ok"
        except (httpx.HTTPError, ValueError) as e:
            log.info("expansion failed: %s", type(e).__name__)
            res.final_url = current
            res.redirect_chain = chain
            res.expansion_status = "unavailable"

    async def _request(self, url: str) -> httpx.Response:
        try:
            resp = await self.client.head(url, timeout=TIMEOUT_S, follow_redirects=False)
            if resp.status_code not in (403, 405, 501):
                return resp
        except httpx.HTTPError:
            pass
        async with self.client.stream("GET", url, timeout=TIMEOUT_S, follow_redirects=False) as resp:
            return resp  # body is never read

    async def _safe_browsing(self, results: list[LinkResult]) -> None:
        if not results:
            return
        if not self.safe_browsing_key:
            return  # stays "unavailable"
        entries = sorted({normalize_url(r.url) for r in results} | {r.final_url for r in results if r.final_url})
        body = {
            "client": {"clientId": "scam-checker", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in entries],
            },
        }
        try:
            resp = await self.client.post(SAFE_BROWSING_URL, params={"key": self.safe_browsing_key}, json=body, timeout=TIMEOUT_S)
            resp.raise_for_status()
            matches = resp.json().get("matches", [])
        except (httpx.HTTPError, ValueError) as e:
            log.info("safe browsing unavailable: %s", type(e).__name__)
            return
        for r in results:
            urls = {normalize_url(r.url), r.final_url}
            r.threats = sorted({m.get("threatType", "UNKNOWN") for m in matches if m.get("threat", {}).get("url") in urls})
            r.safe_browsing = "threat" if r.threats else "clean"

    async def domain_age(self, domain: str) -> tuple[int | None, str]:
        if domain in self._whois_cache:
            age = self._whois_cache[domain]
            return age, "ok" if age is not None else "unavailable"
        try:
            created = await asyncio.wait_for(asyncio.to_thread(self.whois_func, domain), WHOIS_TIMEOUT_S)
            age = _age_days(created)
        except Exception as e:  # whois libraries raise many different errors
            log.info("whois unavailable for domain: %s", type(e).__name__)
            age = None
        self._whois_cache[domain] = age
        return age, "ok" if age is not None else "unavailable"


def _python_whois(domain: str) -> Any:
    import whois  # python-whois

    return whois.whois(domain).creation_date


def _age_days(created: Any) -> int | None:
    if isinstance(created, list):
        created = min((c for c in created if isinstance(c, datetime)), default=None)
    if not isinstance(created, datetime):
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - created).days)
