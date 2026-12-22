# bot.py: Telegram bot entry point. Handles /start, /help, text messages and screenshots, runs the checks
# (app/pipeline.py, with the LLM chosen by LLM_PROVIDER), rate-limits users and replies in their language.
# Run with:  python -m app.bot
from __future__ import annotations

import logging
import time
from collections import defaultdict, deque

from telegram import Update
from telegram.constants import ChatAction
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from .config import ConfigError, Settings, load_settings
from .extractor import detect_language
from .link_checker import LinkChecker
from .llm import get_provider
from .llm.base import MAX_IMAGE_BYTES
from .models import Verdict
from .pipeline import Pipeline
from .storage import Storage

log = logging.getLogger("scam_checker")

EMOJI = {"SAFE": "✅", "SUSPICIOUS": "⚠️", "SCAM": "🚨"}

UI = {
    "en": {
        "verdict": "Verdict", "why": "Why", "todo": "What to do",
        "report": "Report it at cybercrime.gov.in or call 1930. Never share OTP, PIN or CVV.",
        "start": ("Hi! I help you check if a message is a scam.\n\n"
                  "Forward or paste an SMS / WhatsApp message or a link, or send a screenshot. "
                  "I'll tell you if it looks SAFE, SUSPICIOUS or a SCAM.\n\n"
                  "I don't keep your screenshots. Phone numbers and UPI IDs are masked in my records."),
        "help": ("How to use:\n"
                 "• Paste or forward the message text\n"
                 "• Or send a screenshot of it\n"
                 "• Or send just the link\n\n"
                 "I check links (redirects, Google Safe Browsing, domain age, fake bank sites) and common Indian scam patterns.\n"
                 "If you lost money, call 1930 immediately or report at cybercrime.gov.in."),
        "limit": "You've reached the limit of {n} checks per hour. Please try again later.",
        "no_text": "I couldn't read any text in that image. Please paste the message text instead.",
        "image_error": "Sorry, I couldn't read that image right now. Please paste the message text instead.",
        "too_big": "That image is too large. Please send a smaller screenshot.",
    },
    "hi": {
        "verdict": "नतीजा", "why": "क्यों", "todo": "क्या करें",
        "report": "cybercrime.gov.in पर शिकायत करें या 1930 पर कॉल करें। OTP, PIN या CVV कभी किसी को न बताएं।",
        "start": ("नमस्ते! मैं जांचने में मदद करता हूं कि कोई संदेश धोखाधड़ी है या नहीं।\n\n"
                  "SMS / WhatsApp संदेश या लिंक भेजें, या स्क्रीनशॉट भेजें। मैं बताऊंगा कि यह SAFE, SUSPICIOUS या SCAM है।\n\n"
                  "मैं आपके स्क्रीनशॉट नहीं रखता। फोन नंबर और UPI ID छिपा कर रखे जाते हैं।"),
        "help": ("कैसे इस्तेमाल करें:\n• संदेश का टेक्स्ट भेजें या फॉरवर्ड करें\n• या उसका स्क्रीनशॉट भेजें\n• या सिर्फ लिंक भेजें\n\n"
                 "पैसे गए हों तो तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत करें।"),
        "limit": "आपने एक घंटे में {n} जांच की सीमा पूरी कर ली है। कृपया बाद में कोशिश करें।",
        "no_text": "इस फोटो में कोई टेक्स्ट नहीं पढ़ पाया। कृपया संदेश का टेक्स्ट भेजें।",
        "image_error": "माफ़ कीजिए, अभी यह फोटो नहीं पढ़ पाया। कृपया संदेश का टेक्स्ट भेजें।",
        "too_big": "यह फोटो बहुत बड़ी है। कृपया छोटा स्क्रीनशॉट भेजें।",
    },
    "te": {
        "verdict": "ఫలితం", "why": "ఎందుకు", "todo": "ఏం చేయాలి",
        "report": "cybercrime.gov.in లో ఫిర్యాదు చేయండి లేదా 1930కి కాల్ చేయండి. OTP, PIN లేదా CVV ఎప్పుడూ ఎవరికీ చెప్పకండి.",
        "start": ("నమస్తే! ఒక సందేశం మోసమా కాదా అని తనిఖీ చేయడంలో నేను సహాయం చేస్తాను.\n\n"
                  "SMS / WhatsApp సందేశం లేదా లింక్ పంపండి, లేదా స్క్రీన్‌షాట్ పంపండి. అది SAFE, SUSPICIOUS లేదా SCAM అని చెబుతాను.\n\n"
                  "మీ స్క్రీన్‌షాట్‌లను నేను దాచుకోను. ఫోన్ నంబర్లు, UPI IDలు దాచబడతాయి."),
        "help": ("ఎలా వాడాలి:\n• సందేశం టెక్స్ట్ పంపండి లేదా ఫార్వర్డ్ చేయండి\n• లేదా దాని స్క్రీన్‌షాట్ పంపండి\n• లేదా లింక్ మాత్రమే పంపండి\n\n"
                 "డబ్బు పోయి ఉంటే వెంటనే 1930కి కాల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి."),
        "limit": "మీరు గంటకు {n} తనిఖీల పరిమితిని చేరుకున్నారు. దయచేసి తర్వాత ప్రయత్నించండి.",
        "no_text": "ఈ చిత్రంలో టెక్స్ట్ చదవలేకపోయాను. దయచేసి సందేశం టెక్స్ట్ పంపండి.",
        "image_error": "క్షమించండి, ఇప్పుడు ఈ చిత్రాన్ని చదవలేకపోయాను. దయచేసి సందేశం టెక్స్ట్ పంపండి.",
        "too_big": "ఈ చిత్రం చాలా పెద్దది. దయచేసి చిన్న స్క్రీన్‌షాట్ పంపండి.",
    },
}


class RateLimiter:
    """Sliding one-hour window per user, kept in memory."""

    def __init__(self, limit: int, window_s: float = 3600.0) -> None:
        self.limit, self.window_s = limit, window_s
        self._hits: dict[int, deque[float]] = defaultdict(deque)

    def allow(self, user_id: int, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        hits = self._hits[user_id]
        while hits and now - hits[0] >= self.window_s:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        return True


def format_reply(v: Verdict) -> str:
    t = UI[v.language]
    lines = [
        f"{EMOJI[v.verdict]} {t['verdict']}: {v.verdict} ({v.confidence}%)",
        f"{t['why']}: {v.reason}",
        f"{t['todo']}: " + " ".join(s.strip() for s in v.advice[:2]),
    ]
    if v.verdict == "SCAM":
        lines.append(t["report"])
    return "\n".join(lines)


def ui_language(update: Update, text: str | None = None) -> str:
    if text:
        lang = detect_language(text)
        if lang != "en":
            return lang
    code = (update.effective_user.language_code or "") if update.effective_user else ""
    return code[:2] if code[:2] in ("hi", "te") else "en"


# ---------- handlers ----------

def _pipeline(context: ContextTypes.DEFAULT_TYPE) -> Pipeline:
    return context.application.bot_data["pipeline"]


def _limiter(context: ContextTypes.DEFAULT_TYPE) -> RateLimiter:
    return context.application.bot_data["limiter"]


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(UI[ui_language(update)]["start"])


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(UI[ui_language(update)]["help"])


async def _allowed(update: Update, context: ContextTypes.DEFAULT_TYPE, lang: str) -> bool:
    limiter = _limiter(context)
    if limiter.allow(update.effective_user.id):
        return True
    await update.effective_message.reply_text(UI[lang]["limit"].format(n=limiter.limit))
    return False


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    text = msg.text or ""
    lang = ui_language(update, text)
    if not await _allowed(update, context, lang):
        return
    await msg.chat.send_action(ChatAction.TYPING)
    result = await _pipeline(context).check_text(text, "text")
    await msg.reply_text(format_reply(result.verdict), disable_web_page_preview=True)


async def on_image(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    caption = msg.caption or ""
    lang = ui_language(update, caption)
    if not await _allowed(update, context, lang):
        return
    if msg.photo:
        tg_file, media_type, size = msg.photo[-1], "image/jpeg", msg.photo[-1].file_size
    else:
        tg_file, media_type, size = msg.document, msg.document.mime_type or "image/jpeg", msg.document.file_size
    if media_type not in ("image/jpeg", "image/png", "image/webp", "image/gif"):
        media_type = "image/jpeg"
    if size and size > MAX_IMAGE_BYTES:
        await msg.reply_text(UI[lang]["too_big"])
        return
    pipeline = _pipeline(context)
    if pipeline.provider is None:  # LLM_PROVIDER=none: nothing can read images
        await msg.reply_text(UI[lang]["image_error"])
        return
    await msg.chat.send_action(ChatAction.TYPING)
    try:
        f = await tg_file.get_file()
        image = bytes(await f.download_as_bytearray())  # kept in memory only, never saved
    except Exception:
        log.exception("could not download image")
        await msg.reply_text(UI[lang]["image_error"])
        return
    text = await pipeline.read_image(image, media_type)
    del image
    if text is None:
        await msg.reply_text(UI[lang]["image_error"])
        return
    full = "\n".join(p for p in (caption, text) if p).strip()
    if not full:
        await msg.reply_text(UI[lang]["no_text"])
        return
    result = await pipeline.check_text(full, "photo")
    await msg.reply_text(format_reply(result.verdict), disable_web_page_preview=True)


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    log.error("unhandled error: %s", type(context.error).__name__, exc_info=context.error)


def build_application(settings: Settings) -> Application:
    async def post_init(app: Application) -> None:
        app.bot_data["pipeline"] = Pipeline(get_provider(settings), LinkChecker(settings.google_safe_browsing_key),
                                            Storage(settings.db_path))
        app.bot_data["limiter"] = RateLimiter(settings.rate_limit_per_hour)
        log.info("LLM provider: %s (%s)", settings.llm_provider, settings.llm_model or "rules only")

    async def post_shutdown(app: Application) -> None:
        pipeline = app.bot_data.get("pipeline")
        if pipeline:
            await pipeline.aclose()

    app = (Application.builder().token(settings.telegram_bot_token)
           .post_init(post_init).post_shutdown(post_shutdown).concurrent_updates(True).build())
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(MessageHandler(filters.PHOTO | filters.Document.IMAGE, on_image))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its request logs include the bot token in URLs
    try:
        settings = load_settings()
    except ConfigError as e:
        raise SystemExit(str(e))
    build_application(settings).run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
