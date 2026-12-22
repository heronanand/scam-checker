# test_redact.py: privacy protection: secrets (OTP, card, account + IFSC, Aadhaar, PAN, CVV, password) are hidden
# before any LLM call or database write; links, amounts, phones, sender names and UPI bank handles are kept;
# received OTPs get a warning and are never analysed or stored; old checks are deleted after the retention period.
# All numbers here are synthetic test values (4111 1111 1111 1111 is the standard Visa test card).
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import bot
from app.config import ConfigError, load_settings
from app.extractor import extract_all
from app.llm import LLMProvider
from app.models import Evidence, Verdict
from app.patterns import score_patterns
from app.pipeline import Pipeline
from app.privacy import UserHasher
from app.redact import (HIDDEN, looks_like_received_otp, luhn_valid, redact, verhoeff_check_digit,
                        verhoeff_valid)
from app.storage import Storage
from conftest import GENUINE, SCAMS

TEST_CARD = "4111 1111 1111 1111"
AADHAAR = "23456789012" + verhoeff_check_digit("23456789012")  # synthetic, checksum-valid
AADHAAR_SPACED = f"{AADHAAR[:4]} {AADHAAR[4:8]} {AADHAAR[8:]}"
PAN = "ABCPE1234F"


def run(coro):
    return asyncio.run(coro)


def otp_check(text):
    ex = extract_all(text)
    hits, _ = score_patterns(text, ex.urls, ex.urgency_words)
    return looks_like_received_otp(text, {h.id for h in hits})


# ---------- checksums ----------

def test_checksums():
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")
    assert verhoeff_check_digit("236") == "3" and verhoeff_valid("2363") and not verhoeff_valid("2364")
    assert verhoeff_valid(AADHAAR)


# ---------- OTPs ----------

@pytest.mark.parametrize("text", [
    "123456 is your OTP for login to HDFC Bank NetBanking. Valid for 5 mins. Do not share this OTP with anyone.",
    "Your Aadhaar OTP for authentication is 482913. Valid for 10 minutes. -UIDAI",
    "Use verification code 739201 to sign in. Never share this code.",
    "Your one time password is 5521. It expires in 3 minutes.",
    "Your WhatsApp code: 123-456",
    "आपका OTP 739201 है। इसे किसी के साथ साझा न करें। - SBI",
    "మీ OTP 482913. దీనిని ఎవరితోనూ పంచుకోకండి. - HDFC Bank",
])
def test_received_otps_are_recognised_and_hidden(text):
    assert otp_check(text)
    red = redact(text)
    assert red.hidden.get("otp") == 1 and HIDDEN in red.text
    assert not any(code in red.text for code in ("123456", "482913", "739201", "5521", "123-456"))


@pytest.mark.parametrize("text", [
    "Your OTP is 4821. Please share it with our executive to stop the block.",   # someone asking for it
    "Sir please tell me the OTP you received, it is 6 digits",                   # no code in the message
    "Enter UPI PIN 1234 to receive Rs 5,000 from army.buyer@paytm",              # collect-request scam
    "Your order of Rs 1,234 is confirmed",                                       # no OTP word
    "Deliver to PIN code 500001, Hyderabad",                                     # postal PIN code
])
def test_not_a_received_otp(text):
    assert not otp_check(text)


def test_otp_requests_are_still_hidden_but_flagged_as_scams():
    text = "Your OTP is 4821. Please share it with our executive to stop the block."
    red = redact(text)
    assert "4821" not in red.text
    ex = extract_all(red.text)
    hits, _ = score_patterns(red.text, ex.urls, ex.urgency_words)
    assert "otp_request" in {h.id for h in hits}


# ---------- cards, CVV ----------

def test_card_and_cvv_hidden_amount_and_expiry_kept():
    text = f"My card {TEST_CARD} exp 12/27 CVV 123 was charged Rs 5,000 at http://shop.example.com/order/4111"
    red = redact(text)
    assert TEST_CARD not in red.text and "CVV 123" not in red.text
    assert red.hidden == {"card": 1, "cvv": 1}
    assert "Rs 5,000" in red.text and "12/27" in red.text and "http://shop.example.com/order/4111" in red.text


def test_card_without_spaces_and_by_keyword():
    assert redact("Card no 4111111111111111 blocked").hidden == {"card": 1}
    not_luhn = "5105105105105101"
    assert not luhn_valid(not_luhn)
    assert redact(f"debit card {not_luhn}").hidden == {"card": 1}  # card word nearby
    assert redact(f"Order id {not_luhn} shipped").hidden == {}     # neither checksum nor card word


# ---------- Aadhaar, PAN ----------

@pytest.mark.parametrize("text", [f"My Aadhaar is {AADHAAR_SPACED}", f"Aadhaar no {AADHAAR}",
                                  f"Number {AADHAAR_SPACED} linked", f"आधार {AADHAAR_SPACED}",
                                  f"ఆధార్ నంబర్ {AADHAAR}"])
def test_aadhaar_hidden(text):
    red = redact(text)
    assert red.hidden == {"aadhaar": 1} and AADHAAR[:4] not in red.text


def test_twelve_digit_reference_without_checksum_or_keyword_is_kept():
    base = "41234567890"
    ref = base + str((int(verhoeff_check_digit(base)) + 1) % 10)  # deliberately wrong check digit
    assert not verhoeff_valid(ref)
    assert redact(f"UPI Ref No {ref}").text == f"UPI Ref No {ref}"


@pytest.mark.parametrize("text,hidden", [
    (f"Your PAN {PAN} will be blocked", True),
    (f"Update {PAN} today", True),            # valid holder-type letter (P) even without the word PAN
    ("PAN ABCDE1234F not linked", True),      # unusual 4th letter, but the word PAN is there
    ("Code ABCDE1234F", False),               # neither
])
def test_pan(text, hidden):
    red = redact(text)
    assert (red.hidden == {"pan": 1}) is hidden


# ---------- bank accounts, IFSC, passwords ----------

def test_account_and_ifsc_hidden_together():
    red = redact("Transfer Rs 9,999 to A/c No 123456789012, IFSC SBIN0001234 urgently")
    assert red.hidden == {"account": 1, "ifsc": 1}
    assert "123456789012" not in red.text and "SBIN0001234" not in red.text and "Rs 9,999" in red.text


def test_ifsc_alone_is_kept():
    assert redact("Visit branch IFSC SBIN0001234 for help").hidden == {}


def test_account_number_next_to_ifsc_without_keyword():
    red = redact("Send to 9876543210123 SBIN0001234")
    assert red.hidden == {"account": 1, "ifsc": 1}


def test_masked_bank_account_is_kept():
    text = "Rs.2,500.00 debited from A/c XX4521 on 21Dec26"
    assert redact(text).text == text


@pytest.mark.parametrize("text,secret", [("my password is Summer@2024", "Summer@2024"),
                                         ("password: hunter", "hunter"),
                                         ("netbanking pwd=Abc123", "Abc123"),
                                         ("my ATM PIN is 4321", "4321")])
def test_passwords_hidden(text, secret):
    red = redact(text)
    assert secret not in red.text and HIDDEN in red.text


@pytest.mark.parametrize("text,expected", [
    ("my password is Summer@2024.", "my password is [hidden]."),        # no partial leak like "Summer@[hidden]"
    ("Your one time password is 5521. It expires soon.", "Your one time password is [hidden]. It expires soon."),
    (f"card {TEST_CARD}, CVV 123.", "card [hidden], CVV [hidden]."),
])
def test_whole_secret_hidden_and_punctuation_kept(text, expected):
    assert redact(text).text == expected


@pytest.mark.parametrize("text", ["Enter your UPI PIN to receive money", "Do not share your PIN with anyone",
                                  "Your password will expire today, update now"])
def test_password_words_without_a_secret_are_kept(text):
    assert redact(text).text == text


# ---------- things the verdict needs ----------

def test_links_amounts_phones_senders_and_upi_handles_kept():
    text = ("KBC lottery: pay ₹25,00,000 tax Rs 15,490 to kbc.lottery@ybl or call 9876543210. "
            "Claim at https://kbc-prize.top/otp/123456 or kbc-claim.in/verify/5521 -KBC Team")
    assert redact(text).text == text


def test_upi_handle_that_is_an_account_number_keeps_bank_part():
    red = redact("Pay to 123456789012@sbi now")
    assert red.text == f"Pay to {HIDDEN}@sbi now" and red.hidden == {"account": 1}


@pytest.mark.parametrize("sample", SCAMS, ids=lambda s: s["id"])
def test_scam_samples_keep_their_evidence(sample):
    text = sample["text"]
    red = redact(text)
    before, after = extract_all(text), extract_all(red.text)
    assert after.urls == before.urls and after.amounts == before.amounts and after.upi_ids == before.upi_ids
    hits, score = score_patterns(red.text, after.urls, after.urgency_words)
    assert sample["category"] in {h.id for h in hits} and score >= 25


@pytest.mark.parametrize("sample", GENUINE, ids=lambda s: s["id"])
def test_genuine_samples_only_lose_otps(sample):
    red = redact(sample["text"])
    assert set(red.hidden) <= {"otp"}
    assert bool(red.hidden) == (sample["category"] == "otp")


# ---------- pipeline & bot ----------

class RecordingProvider(LLMProvider):
    name = "recording"

    def __init__(self):
        super().__init__("test-model")
        self.seen = []

    async def judge(self, system_prompt, evidence_json):
        self.seen.append(evidence_json)
        return Verdict(verdict="SCAM", confidence=90, reason="r", advice=["a"])

    async def read_image(self, image, media_type="image/jpeg"):
        return ""


def test_received_otp_never_reaches_llm_or_database(tmp_path):
    provider, store = RecordingProvider(), Storage(tmp_path / "c.db")
    result = run(Pipeline(provider, None, store).check_text("123456 is your OTP for login. Do not share it."))
    assert result.verdict.source == "otp_guard" and result.check_id is None
    assert provider.seen == [] and "123456" not in result.evidence.text
    assert store.conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 0
    store.close()


def test_secrets_hidden_before_llm_and_database(tmp_path):
    provider, store = RecordingProvider(), Storage(tmp_path / "c.db")
    text = (f"Dear customer, your card {TEST_CARD} CVV 123 and Aadhaar {AADHAAR_SPACED}, PAN {PAN} "
            f"are blocked. Pay Rs 99 at http://sbi-kyc.top/unblock")
    result = run(Pipeline(provider, None, store).check_text(text))
    sent = provider.seen[0]
    for secret in (TEST_CARD, "CVV 123", AADHAAR_SPACED, PAN):
        assert secret not in sent
    assert "http://sbi-kyc.top/unblock" in sent and "Rs 99" in sent
    assert result.evidence.hidden_items == ["aadhaar", "card", "cvv", "pan"]
    assert '"hidden_items"' in sent
    store.close()
    raw = (tmp_path / "c.db").read_bytes()
    for secret in ("4111 1111", AADHAAR[:8], PAN):
        assert secret.encode() not in raw


class FakeMessage:
    def __init__(self, text=None):
        self.text, self.caption, self.replies = text, None, []

        async def send_action(action):
            return None
        self.chat = SimpleNamespace(send_action=send_action)

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))


@pytest.fixture
def ctx(tmp_path):
    store = Storage(tmp_path / "b.db")
    data = {"pipeline": Pipeline(None, None, store), "limiter": bot.RateLimiter(20),
            "hasher": UserHasher(b"test-secret-0123456789"), "retention_days": 30}
    yield SimpleNamespace(application=SimpleNamespace(bot_data=data), storage=store)
    store.close()


@pytest.mark.parametrize("lang,text", [
    ("en", "482913 is your OTP for login. Valid for 5 minutes."),
    ("hi", "आपका OTP 739201 है। इसे किसी के साथ साझा न करें।"),
    ("te", "మీ OTP 482913. దీనిని ఎవరితోనూ పంచుకోకండి."),
])
def test_bot_replies_otp_warning_in_users_language(ctx, lang, text):
    msg = FakeMessage(text)
    update = SimpleNamespace(effective_user=SimpleNamespace(id=1, language_code=lang), effective_message=msg)
    run(bot.on_text(update, ctx))
    reply, kwargs = msg.replies[0]
    assert reply == bot.UI[lang]["otp_warning"] and kwargs.get("reply_markup") is None
    assert ctx.storage.conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 0


def test_english_otp_warning_wording():
    assert bot.UI["en"]["otp_warning"].startswith(
        "🔐 Never share OTPs or PINs with anyone, including me. If someone asked you for this code, it is a scam.")


@pytest.mark.parametrize("lang", ["en", "hi", "te"])
def test_start_note_mentions_otps_retention_and_forget(ctx, lang):
    msg = FakeMessage()
    update = SimpleNamespace(effective_user=SimpleNamespace(id=1, language_code=lang), effective_message=msg)
    run(bot.start_cmd(update, ctx))
    text = msg.replies[0][0]
    assert "30" in text and "/forget" in text and "OTP" in text and "PIN" in text and "{days}" not in text


# ---------- retention ----------

def _ev():
    return Evidence(input_type="text", language="en", text="msg")


def test_delete_older_than_removes_old_checks_and_their_feedback(tmp_path):
    store = Storage(tmp_path / "r.db")
    now = datetime(2026, 12, 22, tzinfo=timezone.utc)
    v = Verdict(verdict="SAFE", confidence=50, reason="r")
    old = store.save_check(_ev(), v, created_at=(now - timedelta(days=31)).isoformat(timespec="seconds"))
    edge = store.save_check(_ev(), v, created_at=(now - timedelta(days=29)).isoformat(timespec="seconds"))
    new = store.save_check(_ev(), v, created_at=now.isoformat(timespec="seconds"))
    store.set_corrected_label(old, "SCAM")
    assert store.delete_older_than(30, now=now) == 1
    assert [r[0] for r in store.conn.execute("SELECT id FROM checks ORDER BY id")] == [edge, new]
    assert store.get_feedback(old) is None
    store.close()


def test_retention_loop_runs_at_startup_and_repeats(tmp_path):
    store = Storage(tmp_path / "l.db")
    v = Verdict(verdict="SAFE", confidence=50, reason="r")
    store.save_check(_ev(), v, created_at="2000-01-01T00:00:00+00:00")
    calls = []
    original = store.delete_older_than

    def counting(days, now=None):
        calls.append(days)
        return original(days, now)
    store.delete_older_than = counting

    async def go():
        task = asyncio.create_task(bot.retention_loop(store, 30, interval_s=0.01))
        await asyncio.sleep(0.1)
        task.cancel()
    run(go())
    assert len(calls) >= 2 and calls[0] == 30
    assert store.conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 0
    store.close()


def test_purge_never_raises():
    class Broken:
        def delete_older_than(self, days):
            raise RuntimeError("db locked")
    assert run(bot.purge_old_checks(Broken(), 30)) == 0


def test_retention_days_setting(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    for k in ("ADMIN_USER_ID", "USER_HASH_SECRET"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("RETENTION_DAYS", "7")
    assert load_settings(env_file=None, require_telegram=False).retention_days == 7
    monkeypatch.setenv("RETENTION_DAYS", "0")
    with pytest.raises(ConfigError, match="RETENTION_DAYS"):
        load_settings(env_file=None, require_telegram=False)
