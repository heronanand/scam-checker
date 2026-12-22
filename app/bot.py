# bot.py: Telegram bot entry point. Handles /start (with privacy note), /help, /forget, /stats (admin only),
# text messages and screenshots, and 👍/👎 feedback buttons under each verdict. Checks run through
# app/pipeline.py with the LLM chosen by LLM_PROVIDER. Replies in the user's language (en / hi / te).
# Run with:  python -m app.bot
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import defaultdict, deque

from telegram import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ChatAction
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

from .config import ConfigError, Settings, load_settings
from .extractor import detect_language
from .link_checker import LinkChecker
from .llm import get_provider
from .llm.base import MAX_IMAGE_BYTES
from .models import Verdict
from .pipeline import Pipeline
from .pricing import load_prices
from .privacy import UserHasher, load_or_create_secret
from .storage import Storage

log = logging.getLogger("scam_checker")

EMOJI = {"SAFE": "✅", "SUSPICIOUS": "⚠️", "SCAM": "🚨"}
LABELS = ("SCAM", "SUSPICIOUS", "SAFE")
FEEDBACK_RE = re.compile(r"^fb:(\d+):(up|down|l:(SCAM|SUSPICIOUS|SAFE))$")

UI = {
    "en": {
        "verdict": "Verdict", "why": "Why", "todo": "What to do",
        "report": "Report it at cybercrime.gov.in or call 1930. Never share OTP, PIN or CVV.",
        "start": ("Hi! I help you check if a message is a scam.\n\n"
                  "Forward or paste an SMS / WhatsApp message or a link, or send a screenshot. "
                  "I'll tell you if it looks SAFE, SUSPICIOUS or a SCAM."),
        "privacy": ("🔒 Privacy\n"
                    "• I store only the message text, with phone numbers and UPI IDs masked, and my verdict. "
                    "Never your screenshots, name or phone number.\n"
                    "• To check a message I send it to an AI service and links to safety-check services.\n"
                    "• If you mark a verdict wrong, that masked message may be used to improve the checker.\n"
                    "• I'm a helper, not a guarantee. If in doubt, don't pay or share anything, and call 1930.\n"
                    "• Send /forget at any time to delete everything you've sent me."),
        "help": ("How to use:\n"
                 "• Paste or forward the message text\n"
                 "• Or send a screenshot of it\n"
                 "• Or send just the link\n\n"
                 "I check links (redirects, Google Safe Browsing, domain age, fake bank sites) and common Indian scam patterns.\n"
                 "Tap 👍 or 👎 under a verdict to tell me if I got it right. /forget deletes your data.\n"
                 "If you lost money, call 1930 immediately or report at cybercrime.gov.in."),
        "limit": "You've reached the limit of {n} checks per hour. Please try again later.",
        "no_text": "I couldn't read any text in that image. Please paste the message text instead.",
        "image_error": "Sorry, I couldn't read that image right now. Please paste the message text instead.",
        "too_big": "That image is too large. Please send a smaller screenshot.",
        "thanks": "Thanks for the feedback!",
        "ask_label": "Sorry I got that wrong. What was it really?",
        "label_saved": "Thanks! Noted as {label}. This helps me get better.",
        "not_yours": "You can only rate your own checks.",
        "gone": "That check no longer exists.",
        "forget_done": "Deleted {n} saved check(s) and any feedback on them.",
        "forget_none": "There was nothing saved for you.",
        "admin_only": "This command is only for the bot admin.",
    },
    "hi": {
        "verdict": "नतीजा", "why": "क्यों", "todo": "क्या करें",
        "report": "cybercrime.gov.in पर शिकायत करें या 1930 पर कॉल करें। OTP, PIN या CVV कभी किसी को न बताएं।",
        "start": ("नमस्ते! मैं जांचने में मदद करता हूं कि कोई संदेश धोखाधड़ी है या नहीं।\n\n"
                  "SMS / WhatsApp संदेश या लिंक भेजें, या स्क्रीनशॉट भेजें। मैं बताऊंगा कि यह SAFE, SUSPICIOUS या SCAM है।"),
        "privacy": ("🔒 निजता\n"
                    "• मैं सिर्फ संदेश का टेक्स्ट (फोन नंबर और UPI ID छिपाकर) और अपना नतीजा रखता हूं। "
                    "आपके स्क्रीनशॉट, नाम या फोन नंबर कभी नहीं।\n"
                    "• जांच के लिए संदेश एक AI सेवा को और लिंक सुरक्षा-जांच सेवाओं को भेजे जाते हैं।\n"
                    "• अगर आप नतीजे को गलत बताते हैं, तो वह छिपाया हुआ संदेश जांच को बेहतर बनाने में इस्तेमाल हो सकता है।\n"
                    "• मैं एक मददगार हूं, गारंटी नहीं। शक हो तो पैसे न भेजें, कुछ शेयर न करें और 1930 पर कॉल करें।\n"
                    "• अपना सारा डेटा मिटाने के लिए कभी भी /forget भेजें।"),
        "help": ("कैसे इस्तेमाल करें:\n• संदेश का टेक्स्ट भेजें या फॉरवर्ड करें\n• या उसका स्क्रीनशॉट भेजें\n• या सिर्फ लिंक भेजें\n\n"
                 "नतीजे के नीचे 👍 या 👎 दबाकर बताएं कि मैं सही था या नहीं। /forget आपका डेटा मिटा देता है।\n"
                 "पैसे गए हों तो तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत करें।"),
        "limit": "आपने एक घंटे में {n} जांच की सीमा पूरी कर ली है। कृपया बाद में कोशिश करें।",
        "no_text": "इस फोटो में कोई टेक्स्ट नहीं पढ़ पाया। कृपया संदेश का टेक्स्ट भेजें।",
        "image_error": "माफ़ कीजिए, अभी यह फोटो नहीं पढ़ पाया। कृपया संदेश का टेक्स्ट भेजें।",
        "too_big": "यह फोटो बहुत बड़ी है। कृपया छोटा स्क्रीनशॉट भेजें।",
        "thanks": "आपकी राय के लिए धन्यवाद!",
        "ask_label": "माफ़ कीजिए, मुझसे गलती हुई। असल में यह क्या था?",
        "label_saved": "धन्यवाद! इसे {label} के रूप में दर्ज किया। इससे मुझे बेहतर होने में मदद मिलेगी।",
        "not_yours": "आप सिर्फ अपनी जांच को रेट कर सकते हैं।",
        "gone": "यह जांच अब मौजूद नहीं है।",
        "forget_done": "आपकी {n} सहेजी गई जांच और उनकी राय मिटा दी गई।",
        "forget_none": "आपका कोई डेटा सहेजा नहीं गया था।",
        "admin_only": "यह कमांड सिर्फ बॉट एडमिन के लिए है।",
    },
    "te": {
        "verdict": "ఫలితం", "why": "ఎందుకు", "todo": "ఏం చేయాలి",
        "report": "cybercrime.gov.in లో ఫిర్యాదు చేయండి లేదా 1930కి కాల్ చేయండి. OTP, PIN లేదా CVV ఎప్పుడూ ఎవరికీ చెప్పకండి.",
        "start": ("నమస్తే! ఒక సందేశం మోసమా కాదా అని తనిఖీ చేయడంలో నేను సహాయం చేస్తాను.\n\n"
                  "SMS / WhatsApp సందేశం లేదా లింక్ పంపండి, లేదా స్క్రీన్‌షాట్ పంపండి. అది SAFE, SUSPICIOUS లేదా SCAM అని చెబుతాను."),
        "privacy": ("🔒 గోప్యత\n"
                    "• నేను సందేశం టెక్స్ట్ (ఫోన్ నంబర్లు, UPI IDలు దాచి) మరియు నా ఫలితం మాత్రమే దాచుకుంటాను. "
                    "మీ స్క్రీన్‌షాట్‌లు, పేరు లేదా ఫోన్ నంబర్ ఎప్పుడూ కాదు.\n"
                    "• తనిఖీ కోసం సందేశాన్ని ఒక AI సేవకు, లింక్‌లను భద్రతా తనిఖీ సేవలకు పంపుతాను.\n"
                    "• మీరు ఫలితం తప్పు అని చెబితే, దాచిన ఆ సందేశం తనిఖీని మెరుగుపరచడానికి ఉపయోగించబడవచ్చు.\n"
                    "• నేను సహాయకుడిని మాత్రమే, హామీ కాదు. సందేహం ఉంటే డబ్బు పంపకండి, ఏదీ పంచుకోకండి, 1930కి కాల్ చేయండి.\n"
                    "• మీ డేటా మొత్తం తొలగించడానికి ఎప్పుడైనా /forget పంపండి."),
        "help": ("ఎలా వాడాలి:\n• సందేశం టెక్స్ట్ పంపండి లేదా ఫార్వర్డ్ చేయండి\n• లేదా దాని స్క్రీన్‌షాట్ పంపండి\n• లేదా లింక్ మాత్రమే పంపండి\n\n"
                 "ఫలితం కింద 👍 లేదా 👎 నొక్కి నేను సరిగ్గా చెప్పానో లేదో చెప్పండి. /forget మీ డేటాను తొలగిస్తుంది.\n"
                 "డబ్బు పోయి ఉంటే వెంటనే 1930కి కాల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి."),
        "limit": "మీరు గంటకు {n} తనిఖీల పరిమితిని చేరుకున్నారు. దయచేసి తర్వాత ప్రయత్నించండి.",
        "no_text": "ఈ చిత్రంలో టెక్స్ట్ చదవలేకపోయాను. దయచేసి సందేశం టెక్స్ట్ పంపండి.",
        "image_error": "క్షమించండి, ఇప్పుడు ఈ చిత్రాన్ని చదవలేకపోయాను. దయచేసి సందేశం టెక్స్ట్ పంపండి.",
        "too_big": "ఈ చిత్రం చాలా పెద్దది. దయచేసి చిన్న స్క్రీన్‌షాట్ పంపండి.",
        "thanks": "మీ అభిప్రాయానికి ధన్యవాదాలు!",
        "ask_label": "క్షమించండి, నేను తప్పు చెప్పాను. అసలు అది ఏమిటి?",
        "label_saved": "ధన్యవాదాలు! దీనిని {label}గా నమోదు చేశాను. ఇది నేను మెరుగుపడటానికి సహాయపడుతుంది.",
        "not_yours": "మీరు మీ సొంత తనిఖీలను మాత్రమే రేట్ చేయగలరు.",
        "gone": "ఆ తనిఖీ ఇప్పుడు లేదు.",
        "forget_done": "మీ {n} సేవ్ చేసిన తనిఖీలు మరియు వాటిపై అభిప్రాయం తొలగించబడ్డాయి.",
        "forget_none": "మీ కోసం ఏదీ సేవ్ చేయబడలేదు.",
        "admin_only": "ఈ కమాండ్ బాట్ అడ్మిన్ కోసం మాత్రమే.",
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


def verdict_keyboard(check_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton("👍", callback_data=f"fb:{check_id}:up"),
                                  InlineKeyboardButton("👎", callback_data=f"fb:{check_id}:down")]])


def label_keyboard(check_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton(f"{EMOJI[label]} {label}", callback_data=f"fb:{check_id}:l:{label}")
                                  for label in LABELS]])


def format_stats(s: dict) -> str:
    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{100 * x:.0f}%"

    total = s["checks_total"] or 1
    split = ", ".join(f"{v} {s['verdicts'][v]} ({100 * s['verdicts'][v] / total:.0f}%)" for v in LABELS)
    latency = "n/a" if s["median_latency_ms"] is None else f"{s['median_latency_ms'] / 1000:.1f} s"
    cost_note = f" ({s['unpriced_checks']} checks have no price in prices.toml)" if s["unpriced_checks"] else ""
    return "\n".join([
        "📊 scam-checker stats (today = India time)",
        f"Checks: {s['checks_today']} today, {s['checks_total']} total",
        f"Unique users: {s['users_today']} today, {s['users_total']} total",
        f"👍 rate: {pct(s['thumbs_up_rate'])} ({s['feedback_up']} 👍 / {s['feedback_down']} 👎, "
        f"{s['corrected']} relabelled)",
        f"Verdicts: {split}",
        f"Median latency: {latency}",
        f"LLM fell back to rules: {pct(s['fallback_rate'])}",
        f"Estimated cost: ${s['cost_today_usd']:.4f} today, ${s['cost_total_usd']:.4f} total{cost_note}",
    ])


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


def _storage(context: ContextTypes.DEFAULT_TYPE) -> Storage:
    return context.application.bot_data["pipeline"].storage


def _hash(context: ContextTypes.DEFAULT_TYPE, update: Update) -> str:
    return context.application.bot_data["hasher"](update.effective_user.id)


def _limiter(context: ContextTypes.DEFAULT_TYPE) -> RateLimiter:
    return context.application.bot_data["limiter"]


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    t = UI[ui_language(update)]
    await update.effective_message.reply_text(f"{t['start']}\n\n{t['privacy']}")


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(UI[ui_language(update)]["help"])


async def forget_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    t = UI[ui_language(update)]
    deleted = await asyncio.to_thread(_storage(context).forget_user, _hash(context, update))
    await update.effective_message.reply_text(t["forget_done"].format(n=deleted) if deleted else t["forget_none"])


async def stats_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    admin = context.application.bot_data.get("admin_user_id")
    if admin is None or update.effective_user.id != admin:
        await update.effective_message.reply_text(UI[ui_language(update)]["admin_only"])
        return
    stats = await asyncio.to_thread(_storage(context).stats, context.application.bot_data.get("prices", {}))
    await update.effective_message.reply_text(format_stats(stats))


async def _allowed(update: Update, context: ContextTypes.DEFAULT_TYPE, lang: str) -> bool:
    limiter = _limiter(context)
    if limiter.allow(update.effective_user.id):
        return True
    await update.effective_message.reply_text(UI[lang]["limit"].format(n=limiter.limit))
    return False


async def _reply_with_verdict(msg, result) -> None:
    markup = verdict_keyboard(result.check_id) if result.check_id is not None else None
    await msg.reply_text(format_reply(result.verdict), disable_web_page_preview=True, reply_markup=markup)


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    text = msg.text or ""
    lang = ui_language(update, text)
    if not await _allowed(update, context, lang):
        return
    await msg.chat.send_action(ChatAction.TYPING)
    result = await _pipeline(context).check_text(text, "text", user_hash=_hash(context, update))
    await _reply_with_verdict(msg, result)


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
    result = await pipeline.check_text(full, "photo", user_hash=_hash(context, update))
    await _reply_with_verdict(msg, result)


async def on_feedback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """👍 / 👎 under a verdict, and the SCAM / SUSPICIOUS / SAFE follow-up after 👎."""
    query = update.callback_query
    m = FEEDBACK_RE.match(query.data or "")
    if not m:
        await query.answer()
        return
    check_id, action, label = int(m.group(1)), m.group(2), m.group(3)
    t = UI[ui_language(update, query.message.text if query.message else None)]
    storage = _storage(context)
    owner = await asyncio.to_thread(storage.check_owner, check_id)
    if owner is None:
        await query.answer(t["gone"], show_alert=True)
        await query.edit_message_reply_markup(reply_markup=None)
        return
    if owner != _hash(context, update):
        await query.answer(t["not_yours"], show_alert=True)
        return
    if action == "up":
        await asyncio.to_thread(storage.set_rating, check_id, "up")
        await query.answer(t["thanks"])
        await query.edit_message_reply_markup(reply_markup=None)
    elif action == "down":
        await asyncio.to_thread(storage.set_rating, check_id, "down")
        await query.answer()
        await query.edit_message_reply_markup(reply_markup=None)
        await query.message.reply_text(t["ask_label"], reply_markup=label_keyboard(check_id))
    else:
        await asyncio.to_thread(storage.set_corrected_label, check_id, label)
        await query.answer(t["thanks"])
        await query.edit_message_text(t["label_saved"].format(label=f"{EMOJI[label]} {label}"))


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    log.error("unhandled error: %s", type(context.error).__name__, exc_info=context.error)


def build_application(settings: Settings) -> Application:
    async def post_init(app: Application) -> None:
        secret = load_or_create_secret(settings.user_hash_secret, settings.db_path.parent)
        app.bot_data["pipeline"] = Pipeline(get_provider(settings), LinkChecker(settings.google_safe_browsing_key),
                                            Storage(settings.db_path))
        app.bot_data["limiter"] = RateLimiter(settings.rate_limit_per_hour)
        app.bot_data["hasher"] = UserHasher(secret)
        app.bot_data["admin_user_id"] = settings.admin_user_id
        app.bot_data["prices"] = load_prices(settings.prices_path)
        log.info("LLM provider: %s (%s)", settings.llm_provider, settings.llm_model or "rules only")
        try:  # the command menu in Telegram; /stats stays hidden
            await app.bot.set_my_commands([BotCommand("start", "About this bot and privacy"),
                                           BotCommand("help", "How to use it"),
                                           BotCommand("forget", "Delete everything you've sent")])
        except Exception:
            log.warning("could not set the command menu")

    async def post_shutdown(app: Application) -> None:
        pipeline = app.bot_data.get("pipeline")
        if pipeline:
            await pipeline.aclose()

    app = (Application.builder().token(settings.telegram_bot_token)
           .post_init(post_init).post_shutdown(post_shutdown).concurrent_updates(True).build())
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("forget", forget_cmd))
    app.add_handler(CommandHandler("stats", stats_cmd))
    app.add_handler(CallbackQueryHandler(on_feedback, pattern=r"^fb:"))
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
