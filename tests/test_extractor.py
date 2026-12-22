# test_extractor.py: regex extraction of URLs, phones, UPI IDs, amounts, urgency words; language detection; masking.
import pytest

from app.extractor import (
    detect_language, extract_all, extract_amounts, extract_phones, extract_upi_ids, extract_urgency,
    extract_urls, mask_text, mask_value,
)
from conftest import GENUINE, SCAMS


def test_urls_with_scheme_www_and_bare():
    text = "Click http://sbi-kyc.top/login, or www.example.in. Also t.me/abc and tsspdcl.in!"
    assert extract_urls(text) == ["http://sbi-kyc.top/login", "www.example.in", "t.me/abc", "tsspdcl.in"]


def test_urls_ignore_emails_amounts_and_sentence_typos():
    text = "Mail help@gmail.com. Rs.2,500.00 debited. Valid for 5 mins.Thanks A/c XX1234"
    assert extract_urls(text) == []


@pytest.mark.parametrize("text,expected", [
    ("Call 9876543210 now", ["+919876543210"]),
    ("Call +91 98765 43210", ["+919876543210"]),
    ("Call +91-9876543210", ["+919876543210"]),
    ("call 09876543210", ["+919876543210"]),
    ("Toll free 1800 000 0001", ["18000000001"]),
    ("Office 040-00000001", ["04000000001"]),
])
def test_phone_formats(text, expected):
    assert extract_phones(text) == expected


def test_phones_skip_long_reference_numbers():
    assert extract_phones("Ref No 412345678901. PNR 4521367890. Order 405-1234567-8901234") == []


def test_upi_ids_but_not_emails():
    text = "Pay to kbc.lottery@ybl or UPI/ramesh.k@oksbi. Email support@company.com"
    assert extract_upi_ids(text) == ["kbc.lottery@ybl", "ramesh.k@oksbi"]


def test_amounts():
    text = "Won ₹25,00,000! Fee Rs 12,500. Paid Rs.2,500.00 and INR 99, రూ.1,200 and 500 rupees"
    assert extract_amounts(text) == ["₹25,00,000", "₹12,500", "₹2,500.00", "₹99", "₹1,200", "₹500"]


def test_amount_not_matched_inside_words():
    assert extract_amounts("within 2 hours 5 minutes") == []


def test_urgency_multilingual():
    assert "immediately" in extract_urgency("Update KYC immediately")
    assert "within 12 hours" in extract_urgency("Update within 12 hours")
    assert "तुरंत" in extract_urgency("तुरंत अपडेट करें")
    assert "వెంటనే" in extract_urgency("వెంటనే కాల్ చేయండి")
    assert extract_urgency("Your order was delivered.") == []


@pytest.mark.parametrize("sample", SCAMS + GENUINE, ids=lambda s: s["id"])
def test_language_detection_on_samples(sample):
    assert detect_language(sample["text"]) == sample["language"]


def test_extract_all_on_scam_sample():
    sample = next(s for s in SCAMS if s["id"] == "lottery_kbc")
    ex = extract_all(sample["text"])
    assert ex.upi_ids == ["kbc.lottery@ybl"]
    assert ex.phones == []  # samples use non-dialable placeholders like 98XXXXXX02
    assert "₹25,00,000" in ex.amounts


def test_masked_placeholders_are_not_phones():
    assert extract_phones("Call 98XXXXXX01 or 18XXXXXXX07") == []


def test_masking_keeps_last_four():
    assert mask_value("kbc.lottery@ybl") == "***********@ybl"
    assert mask_value("+919876543210") == "*********3210"
    masked = mask_text("Pay kbc.lottery@ybl or call 9876543210")
    assert "kbc.lottery" not in masked and "98765" not in masked
    assert masked.endswith("3210") and "@ybl" in masked
