# test_link_checker.py: link checks with all network mocked (httpx.MockTransport, fake DNS resolver, fake WHOIS).
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.link_checker import MAX_HOPS, SAFE_BROWSING_URL, LinkChecker, check_lookalike


async def public_resolver(host):
    return ["93.184.216.34"]


def whois_days_ago(days):
    return lambda domain: datetime.now(timezone.utc) - timedelta(days=days)


def make_checker(handler, key="test-key", whois=whois_days_ago(10), resolver=public_resolver):
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return LinkChecker(key, client=client, resolver=resolver, whois_func=whois)


def run(coro):
    return asyncio.run(coro)


def test_expands_short_link_and_flags_lookalike_and_safe_browsing():
    seen_methods = []

    def handler(request: httpx.Request):
        if str(request.url).startswith(SAFE_BROWSING_URL):
            body = request.read().decode()
            assert "sbi-kyc-update.top" in body
            return httpx.Response(200, json={"matches": [
                {"threatType": "SOCIAL_ENGINEERING", "threat": {"url": "http://sbi-kyc-update.top/login"}}]})
        seen_methods.append(request.method)
        if request.url.host == "bit.ly":
            return httpx.Response(301, headers={"location": "http://sbi-kyc-update.top/login"})
        return httpx.Response(200)

    [res] = run(make_checker(handler).check_all(["http://bit.ly/abc"]))
    assert res.is_shortener
    assert res.expansion_status == "ok"
    assert res.final_url == "http://sbi-kyc-update.top/login"
    assert res.redirect_chain == ["http://bit.ly/abc", "http://sbi-kyc-update.top/login"]
    assert res.domain == "sbi-kyc-update.top"
    assert res.lookalike_of == "sbi" and not res.is_official
    assert res.safe_browsing == "threat" and res.threats == ["SOCIAL_ENGINEERING"]
    assert res.domain_age_days == 10 and res.whois_status == "ok"
    assert seen_methods == ["HEAD", "HEAD"]


def test_get_used_when_head_not_allowed():
    methods = []

    def handler(request):
        methods.append(request.method)
        if request.method == "HEAD":
            return httpx.Response(405)
        return httpx.Response(200)

    [res] = run(make_checker(handler, key=None).check_all(["https://example.com"]))
    assert methods == ["HEAD", "GET"]
    assert res.expansion_status == "ok"


def test_redirect_loop_stops_after_max_hops():
    def handler(request):
        n = int(request.url.path.strip("/") or 0)
        return httpx.Response(302, headers={"location": f"/{n + 1}"})

    [res] = run(make_checker(handler, key=None).check_all(["http://loop.example.com/0"]))
    assert len(res.redirect_chain) == MAX_HOPS + 1


def test_network_failures_are_marked_unavailable_not_raised():
    def handler(request):
        raise httpx.ConnectTimeout("timeout")

    def broken_whois(domain):
        raise RuntimeError("whois down")

    [res] = run(make_checker(handler, whois=broken_whois).check_all(["http://some-site.xyz/a"]))
    assert res.expansion_status == "unavailable"
    assert res.safe_browsing == "unavailable"
    assert res.whois_status == "unavailable" and res.domain_age_days is None


def test_missing_safe_browsing_key_is_unavailable():
    [res] = run(make_checker(lambda r: httpx.Response(200), key=None).check_all(["https://amzn.in/d/x"]))
    assert res.safe_browsing == "unavailable"


def test_private_addresses_are_never_fetched():
    def handler(request):
        raise AssertionError("must not fetch internal address")

    async def private_resolver(host):
        return ["10.0.0.5"]

    [res] = run(make_checker(handler, key=None, resolver=private_resolver).check_all(["http://intranet.example.com"]))
    assert res.expansion_status == "skipped"
    [res2] = run(make_checker(handler, key=None).check_all(["http://127.0.0.1:8080/admin"]))
    assert res2.expansion_status == "skipped"


def test_whois_list_of_dates_uses_earliest():
    old = datetime(2000, 1, 1)
    checker = make_checker(lambda r: httpx.Response(200), key=None, whois=lambda d: [old, datetime(2020, 1, 1)])
    age, status = run(checker.domain_age("hdfcbank.com"))
    assert status == "ok" and age > 9000


@pytest.mark.parametrize("url,official,brand", [
    ("https://www.onlinesbi.sbi/", True, None),
    ("https://sbi.co.in", True, None),
    ("https://www.hdfcbank.com/personal", True, None),
    ("https://www.incometax.gov.in/iec", True, None),
    ("www.indiapost.gov.in", True, None),
    ("https://uidai.gov.in", True, None),
    ("https://www.npci.org.in", True, None),
    ("http://sbi-kyc-update.top/login", False, "sbi"),
    ("http://hdfc-kyc-verify.xyz", False, "hdfc"),
    ("https://icicibank.secure-login.co", False, "icici"),
    ("https://axisbank-rewards.in", False, "axis"),
    ("https://incometax-refund.org", False, "incometax"),
    ("https://indiapost-redeliver.com/in", False, "indiapost"),
    ("https://uidai-update.online", False, "uidai"),
    ("https://npci-upi-support.com", False, "npci"),
    ("https://uidal.in", False, "uidai"),
    ("https://amzn.in/d/abc", False, None),
    ("https://taxisforhire.com", False, None),
])
def test_lookalike_detection(url, official, brand):
    assert check_lookalike(url) == (official, brand)
