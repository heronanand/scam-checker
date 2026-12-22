# test_pilot.py: pilot features: 👍/👎 feedback buttons and relabelling, /start privacy note, /forget with hashed
# user ids, admin-only /stats, schema migration of old databases, the feedback export script, and the Dockerfile.
import asyncio
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import bot
from app.config import ConfigError, load_settings
from app.models import Evidence, Verdict
from app.pipeline import Pipeline
from app.pricing import load_prices
from app.privacy import SECRET_FILE_NAME, UserHasher, load_or_create_secret
from app.storage import Storage
from eval.run_eval import load_dataset

ROOT = Path(__file__).resolve().parents[1]
SECRET = b"test-secret-0123456789abcdef"
ALICE, BOB, ADMIN = 111111111, 222222222, 999999999


def run(coro):
    return asyncio.run(coro)


# ---------- fake Telegram objects ----------

class FakeMessage:
    def __init__(self, text=None):
        self.text, self.caption, self.photo, self.document = text, None, None, None
        self.replies = []

        async def send_action(action):
            return None
        self.chat = SimpleNamespace(send_action=send_action)

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return FakeMessage(text)


class FakeQuery:
    def __init__(self, data, message):
        self.data, self.message = data, message
        self.answers, self.markup_cleared, self.edited_text = [], False, None

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))

    async def edit_message_reply_markup(self, reply_markup=None):
        self.markup_cleared = reply_markup is None

    async def edit_message_text(self, text, **kwargs):
        self.edited_text = text


def make_update(user_id, text=None, lang="en", query=None):
    msg = FakeMessage(text)
    return SimpleNamespace(effective_user=SimpleNamespace(id=user_id, language_code=lang),
                           effective_message=msg, callback_query=query)


@pytest.fixture
def ctx(tmp_path):
    storage = Storage(tmp_path / "checks.db")
    bot_data = {"pipeline": Pipeline(None, None, storage), "limiter": bot.RateLimiter(20),
                "hasher": UserHasher(SECRET), "admin_user_id": ADMIN, "prices": load_prices()}
    yield SimpleNamespace(application=SimpleNamespace(bot_data=bot_data), storage=storage, db=tmp_path / "checks.db")
    storage.close()


def send_text(ctx, user_id, text):
    update = make_update(user_id, text)
    run(bot.on_text(update, ctx))
    reply, kwargs = update.effective_message.replies[-1]
    return reply, kwargs["reply_markup"]


def press(ctx, user_id, data, message_text="✅ Verdict: SAFE (60%)"):
    query = FakeQuery(data, FakeMessage(message_text))
    run(bot.on_feedback(make_update(user_id, query=query), ctx))
    return query


def callback_data(markup):
    return [b.callback_data for row in markup.inline_keyboard for b in row]


# ---------- verdict buttons & feedback ----------

def test_every_verdict_gets_thumbs_buttons_linked_to_check(ctx):
    reply, markup = send_text(ctx, ALICE, "Your SBI account is blocked, share OTP now")
    data = callback_data(markup)
    check_id = int(data[0].split(":")[1])
    assert data == [f"fb:{check_id}:up", f"fb:{check_id}:down"]
    assert [b.text for b in markup.inline_keyboard[0]] == ["👍", "👎"]
    assert ctx.storage.check_owner(check_id) == UserHasher(SECRET)(ALICE)


def test_raw_telegram_id_never_stored(ctx):
    send_text(ctx, ALICE, "hello, is this safe? http://example.com")
    ctx.storage.conn.commit()
    assert str(ALICE).encode() not in ctx.db.read_bytes()


def test_thumbs_up(ctx):
    _, markup = send_text(ctx, ALICE, "Your Amazon order has been delivered.")
    check_id = int(callback_data(markup)[0].split(":")[1])
    q = press(ctx, ALICE, f"fb:{check_id}:up")
    assert ctx.storage.get_feedback(check_id) == {"rating": "up", "corrected_label": None}
    assert q.markup_cleared and q.answers[0][0] == bot.UI["en"]["thanks"]


def test_thumbs_down_asks_what_it_really_was_then_saves_label(ctx):
    _, markup = send_text(ctx, ALICE, "Congrats! Free iPhone, pay Rs 99 delivery: https://free-iphone-offer.shop")
    check_id = int(callback_data(markup)[0].split(":")[1])
    q = press(ctx, ALICE, f"fb:{check_id}:down")
    assert ctx.storage.get_feedback(check_id) == {"rating": "down", "corrected_label": None}
    assert q.markup_cleared
    question, kwargs = q.message.replies[-1]
    assert question == bot.UI["en"]["ask_label"]
    assert callback_data(kwargs["reply_markup"]) == [f"fb:{check_id}:l:{x}" for x in ("SCAM", "SUSPICIOUS", "SAFE")]

    q2 = press(ctx, ALICE, f"fb:{check_id}:l:SCAM", message_text=question)
    assert ctx.storage.get_feedback(check_id) == {"rating": "down", "corrected_label": "SCAM"}
    assert "SCAM" in q2.edited_text


def test_changing_mind_to_thumbs_up_clears_label(ctx):
    _, markup = send_text(ctx, ALICE, "hello")
    check_id = int(callback_data(markup)[0].split(":")[1])
    press(ctx, ALICE, f"fb:{check_id}:l:SUSPICIOUS")
    press(ctx, ALICE, f"fb:{check_id}:up")
    assert ctx.storage.get_feedback(check_id) == {"rating": "up", "corrected_label": None}


def test_cannot_rate_someone_elses_check(ctx):
    _, markup = send_text(ctx, ALICE, "hello")
    check_id = int(callback_data(markup)[0].split(":")[1])
    q = press(ctx, BOB, f"fb:{check_id}:down")
    assert ctx.storage.get_feedback(check_id) is None
    assert q.answers == [(bot.UI["en"]["not_yours"], True)]


def test_feedback_on_deleted_check(ctx):
    q = press(ctx, ALICE, "fb:424242:up")
    assert q.answers == [(bot.UI["en"]["gone"], True)] and q.markup_cleared


def test_feedback_question_in_users_language(ctx):
    _, markup = send_text(ctx, ALICE, "आपका खाता आज बंद कर दिया जाएगा। तुरंत केवाईसी अपडेट करें।")
    check_id = int(callback_data(markup)[0].split(":")[1])
    q = press(ctx, ALICE, f"fb:{check_id}:down", message_text="🚨 नतीजा: SCAM (80%)")
    assert q.message.replies[-1][0] == bot.UI["hi"]["ask_label"]


def test_callback_data_fits_telegram_limit():
    for markup in (bot.verdict_keyboard(10**12), bot.label_keyboard(10**12)):
        assert all(len(d.encode()) <= 64 for d in callback_data(markup))


def test_malformed_callback_is_ignored(ctx):
    q = press(ctx, ALICE, "fb:abc:drop table")
    assert q.answers == [(None, False)]


# ---------- /start, /forget, /stats ----------

@pytest.mark.parametrize("lang", ["en", "hi", "te"])
def test_start_shows_privacy_note(ctx, lang):
    update = make_update(ALICE, lang=lang)
    run(bot.start_cmd(update, ctx))
    text = update.effective_message.replies[0][0]
    assert "/forget" in text and "1930" in text and bot.UI[lang]["privacy"].format(days=30) in text


def test_forget_deletes_only_that_users_checks_and_feedback(ctx):
    _, m1 = send_text(ctx, ALICE, "first")
    send_text(ctx, ALICE, "second")
    send_text(ctx, BOB, "bob's message")
    alice_check = int(callback_data(m1)[0].split(":")[1])
    press(ctx, ALICE, f"fb:{alice_check}:up")

    update = make_update(ALICE)
    run(bot.forget_cmd(update, ctx))
    assert update.effective_message.replies[0][0] == bot.UI["en"]["forget_done"].format(n=2)
    rows = ctx.storage.conn.execute("SELECT masked_text FROM checks").fetchall()
    assert [r[0] for r in rows] == ["bob's message"]
    assert ctx.storage.conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0] == 0

    again = make_update(ALICE)
    run(bot.forget_cmd(again, ctx))
    assert again.effective_message.replies[0][0] == bot.UI["en"]["forget_none"]


def test_stats_admin_only(ctx):
    send_text(ctx, ALICE, "hello")
    update = make_update(BOB)
    run(bot.stats_cmd(update, ctx))
    assert update.effective_message.replies[0][0] == bot.UI["en"]["admin_only"]

    admin = make_update(ADMIN)
    run(bot.stats_cmd(admin, ctx))
    text = admin.effective_message.replies[0][0]
    assert "Checks: 1 today, 1 total" in text and "Unique users: 1 today, 1 total" in text


def test_stats_disabled_without_admin(ctx):
    ctx.application.bot_data["admin_user_id"] = None
    update = make_update(ADMIN)
    run(bot.stats_cmd(update, ctx))
    assert update.effective_message.replies[0][0] == bot.UI["en"]["admin_only"]


def _evidence(text="msg"):
    return Evidence(input_type="text", language="en", text=text)


def test_storage_stats_numbers(tmp_path):
    s = Storage(tmp_path / "s.db")
    now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)  # 17:30 IST
    yesterday = "2026-12-21T12:00:00+00:00"
    early_today_ist = "2026-12-21T19:00:00+00:00"  # 00:30 IST on the 22nd: counts as today in India
    v = lambda verdict, source="llm": Verdict(verdict=verdict, confidence=80, reason="r", source=source)  # noqa: E731
    ids = [
        s.save_check(_evidence(), v("SCAM"), user_hash="a", provider="claude", model="claude-sonnet-5-5",
                     latency_ms=1000, input_tokens=1_000_000, output_tokens=0, created_at=yesterday),
        s.save_check(_evidence(), v("SAFE"), user_hash="b", provider="claude", model="claude-sonnet-5-5",
                     latency_ms=3000, input_tokens=0, output_tokens=100_000, created_at=early_today_ist),
        s.save_check(_evidence(), v("SAFE", "rules"), user_hash="a", provider="openai", model="unpriced",
                     latency_ms=2000, input_tokens=500, output_tokens=50, created_at=now.isoformat()),
    ]
    s.set_rating(ids[0], "up")
    s.set_rating(ids[1], "up")
    s.set_corrected_label(ids[2], "SCAM")
    st = s.stats(load_prices(), now=now)
    assert (st["checks_today"], st["checks_total"]) == (2, 3)
    assert (st["users_today"], st["users_total"]) == (2, 2)
    assert st["verdicts"] == {"SCAM": 1, "SUSPICIOUS": 0, "SAFE": 2}
    assert st["thumbs_up_rate"] == pytest.approx(2 / 3) and st["corrected"] == 1
    assert st["median_latency_ms"] == 2000
    assert st["fallback_rate"] == pytest.approx(1 / 3)
    assert st["cost_total_usd"] == pytest.approx(2.0 + 1.0)  # sonnet: $2/M in, $10/M out
    assert st["cost_today_usd"] == pytest.approx(1.0)
    assert st["unpriced_checks"] == 1
    assert "1 checks have no price" in bot.format_stats(st)
    s.close()


def test_stats_on_empty_database(tmp_path):
    s = Storage(tmp_path / "e.db")
    st = s.stats({})
    assert st["checks_total"] == 0 and st["thumbs_up_rate"] is None and st["median_latency_ms"] is None
    assert "Checks: 0 today, 0 total" in bot.format_stats(st)
    s.close()


# ---------- migration ----------

def test_old_database_is_migrated_in_place(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE checks (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, "
                 "input_type TEXT NOT NULL, masked_text TEXT NOT NULL, evidence_json TEXT NOT NULL, "
                 "verdict TEXT NOT NULL, confidence INTEGER NOT NULL, reason TEXT NOT NULL)")
    conn.execute("INSERT INTO checks (created_at, input_type, masked_text, evidence_json, verdict, confidence, reason) "
                 "VALUES ('2026-12-01T00:00:00+00:00', 'text', 'old row', '{}', 'SAFE', 70, 'r')")
    conn.commit()
    conn.close()

    s = Storage(db)
    cols = {r["name"] for r in s.conn.execute("PRAGMA table_info(checks)")}
    assert {"user_hash", "provider", "model", "source", "latency_ms", "input_tokens", "output_tokens"} <= cols
    assert s.conn.execute("SELECT masked_text FROM checks").fetchone()[0] == "old row"
    assert s.forget_user(UserHasher(SECRET)(ALICE)) == 0  # old rows have no owner, so they are left alone
    s.save_check(_evidence(), Verdict(verdict="SAFE", confidence=50, reason="r"), user_hash="x")
    s.close()
    Storage(db).close()  # opening again is a no-op


# ---------- user hashing ----------

def test_user_hash_is_keyed_and_stable():
    h = UserHasher(SECRET)
    assert h(ALICE) == h(ALICE) and h(ALICE) != h(BOB) and len(h(ALICE)) == 64
    assert str(ALICE) not in h(ALICE)
    assert UserHasher(b"another-secret-0123456789")(ALICE) != h(ALICE)
    with pytest.raises(ValueError):
        UserHasher(b"short")


def test_secret_created_once_and_reused(tmp_path):
    first = load_or_create_secret(None, tmp_path)
    assert (tmp_path / SECRET_FILE_NAME).exists()
    assert load_or_create_secret(None, tmp_path) == first
    assert load_or_create_secret("from-env-0123456789", tmp_path) == b"from-env-0123456789"


@pytest.mark.parametrize("env,error", [({"ADMIN_USER_ID": "@heron"}, "ADMIN_USER_ID"),
                                       ({"USER_HASH_SECRET": "short"}, "USER_HASH_SECRET")])
def test_config_validation(monkeypatch, env, error):
    for k in ("TELEGRAM_BOT_TOKEN", "LLM_PROVIDER", "ADMIN_USER_ID", "USER_HASH_SECRET"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "none")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError, match=error):
        load_settings(env_file=None, require_telegram=False)


def test_config_admin_id(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("ADMIN_USER_ID", "123456789")
    monkeypatch.delenv("USER_HASH_SECRET", raising=False)
    assert load_settings(env_file=None, require_telegram=False).admin_user_id == 123456789


# ---------- export script ----------

@pytest.fixture
def export_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("export_feedback", ROOT / "scripts" / "export_feedback.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_export_feedback(tmp_path, export_module, capsys):
    db = tmp_path / "pilot.db"
    s = Storage(db)
    v = Verdict(verdict="SAFE", confidence=60, reason="r")
    relabelled = s.save_check(Evidence(input_type="text", language="en",
                                       text="This is Inspector Sharma, pay to fine.desk@ybl or call 9876543210"), v)
    hindi = s.save_check(Evidence(input_type="photo", language="hi", text="आपका खाता बंद, तुरंत केवाईसी"), v)
    thumbs_down_only = s.save_check(_evidence("no label given"), v)
    thumbs_up = s.save_check(_evidence("correct one"), v)
    s.set_corrected_label(relabelled, "SCAM")
    s.set_corrected_label(hindi, "SUSPICIOUS")
    s.set_rating(thumbs_down_only, "down")
    s.set_rating(thumbs_up, "up")
    s.close()

    out = tmp_path / "dataset.jsonl"
    out.write_text(json.dumps({"id": "existing", "text": "x", "language": "en", "label": "SAFE", "source": "s"}),
                   encoding="utf-8")  # no trailing newline on purpose
    assert export_module.main(["--db", str(db), "--out", str(out), "--dry-run"]) == 0
    assert len(out.read_text(encoding="utf-8").splitlines()) == 1  # dry run writes nothing

    assert export_module.main(["--db", str(db), "--out", str(out)]) == 0
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert [r["id"] for r in rows] == ["existing", f"pilot_{relabelled}", f"pilot_{hindi}"]
    first, second = rows[1], rows[2]
    assert first["label"] == "SCAM" and first["source"] == "pilot feedback" and first["language"] == "en"
    assert "Sharma" not in first["text"] and "9876543210" not in first["text"] and "fine.desk" not in first["text"]
    assert second["language"] == "hi" and second["label"] == "SUSPICIOUS"
    load_dataset(out)  # passes the eval's own validation and masking check

    assert export_module.main(["--db", str(db), "--out", str(out)]) == 0
    assert len(out.read_text(encoding="utf-8").splitlines()) == 3  # re-running adds nothing
    assert "Added 0 row(s)" in capsys.readouterr().out


def test_export_skips_rows_that_still_look_personal(export_module):
    rows, skipped = export_module.build_rows([
        {"id": 1, "masked_text": "Call Mr Unusualname now", "evidence_json": "{}", "corrected_label": "SCAM"},
        {"id": 2, "masked_text": "ok text", "evidence_json": "not json", "corrected_label": "SAFE"},
    ])
    assert [r["id"] for r in rows] == ["pilot_1", "pilot_2"]  # titles are masked, so row 1 is clean
    assert rows[0]["text"] == "Call Mr [NAME] now" and skipped == []


# ---------- Docker ----------

def test_dockerfile_and_dockerignore():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY app/ app/" in dockerfile and "COPY eval/prices.toml" in dockerfile
    assert "USER bot" in dockerfile and 'CMD ["python", "-m", "app.bot"]' in dockerfile
    assert "requirements.txt" in dockerfile and "requirements-dev" not in dockerfile
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert ".env" in ignored and "data/" in ignored
    runtime = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "pytest" not in runtime and "matplotlib" not in runtime
