# scam-checker

A Telegram bot that tells people in India whether an SMS, WhatsApp message, link or screenshot is a scam, in English, Hindi or Telugu.

```
🚨 Verdict: SCAM (92%)
Why: The link imitates SBI on a new domain and the message threatens to block your account today.
What to do: Do not click the link. Block and report the sender.
Report it at cybercrime.gov.in or call 1930. Never share OTP, PIN or CVV.
```

## Features

- **Text, links and screenshots.** Paste or forward a message, send a bare link, or send a screenshot. The bot reads the text out of the image.
- **Indian scam patterns.** Rules for KYC/PAN updates, electricity disconnection, parcels held at customs, "digital arrest" (police/CBI threats), part-time task jobs, lotteries, refunds and cashback, loan apps, OTP/PIN requests, UPI collect requests, sextortion, stock-tip groups and remote-access apps.
- **Link checks.** Follows redirects (HEAD then GET, max 5 hops, 5 s timeout, never runs JavaScript, refuses internal IPs), checks Google Safe Browsing, gets domain age from WHOIS, and flags look-alike domains of SBI, HDFC, ICICI, Axis, NPCI, Income Tax, India Post and UIDAI.
- **Swappable LLM.** Claude, OpenAI, Gemini or a local Ollama model makes the final call from the evidence. With `none`, the bot runs on rules only.
- **Never crashes on a failed check.** If an outside service is down, that check is marked `unavailable`. If the LLM fails, a rule-based verdict is used.
- **Replies in the user's language** (English, Hindi or Telugu) and always gives the national cybercrime helpline (1930) for scams.
- **Privacy by default.** Screenshots are never stored. Phone numbers and UPI IDs are masked in logs and the database.
- **Rate limited** to 20 checks per user per hour.
- **Evaluation tooling.** Compare providers on recall, false positives, F1, latency and cost per 1,000 checks.

## Architecture

```mermaid
flowchart LR
    U([Telegram user]) -->|text / link / screenshot| B[app/bot.py<br/>handlers, rate limit,<br/>reply formatting]
    B -->|screenshot| V[LLM read_image]
    V -->|extracted text| E
    B -->|text| E

    subgraph PIPE["app/pipeline.py"]
        direction TB
        E[extractor.py<br/>URLs, phones, UPI IDs,<br/>₹ amounts, urgency words] --> R[patterns.py<br/>rule-based scam score]
        R --> L[link_checker.py<br/>redirects, Safe Browsing,<br/>WHOIS age, look-alikes]
        L --> J{verdict.py}
    end

    J -->|evidence JSON| LLM[[app/llm/<br/>claude · openai · gemini · ollama]]
    LLM -->|Verdict JSON| J
    J -.->|LLMError or provider = none| RB[rule-based verdict]
    J --> S[(storage.py<br/>SQLite, masked)]
    J --> B
    B -->|verdict, why, what to do| U
```

The same `Pipeline` class runs inside the bot and inside the eval scripts, so the eval measures exactly what users get.

| Module | Job |
|---|---|
| `app/bot.py` | Telegram handlers (`/start`, `/help`, text, photos), rate limiting, reply text in en/hi/te |
| `app/pipeline.py` | Runs one check end to end and returns the verdict, evidence, latency and token usage |
| `app/extractor.py` | Regex extraction, language detection, masking helpers |
| `app/patterns.py` | Weighted rules for common Indian scam types |
| `app/link_checker.py` | Redirect expansion, Safe Browsing v4, WHOIS, look-alike detection |
| `app/verdict.py` | System prompt, evidence formatting, rule-based fallback |
| `app/llm/` | One adapter per provider behind a shared `LLMProvider` interface |
| `app/storage.py` | SQLite log of checks with phone numbers and UPI IDs masked |
| `eval/` | Dataset, masking script, eval runner, comparison table and chart |

## Setup

Requires Python 3.11+.

```bash
git clone <this repo> && cd scam-checker
python -m venv .venv
# Windows:  .venv\Scripts\activate      macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # Windows: copy .env.example .env
```

Edit `.env`. At minimum you need `TELEGRAM_BOT_TOKEN` (from [@BotFather](https://t.me/BotFather)) and the settings for one LLM provider (next section). `GOOGLE_SAFE_BROWSING_KEY` is optional. Without it, that check is marked `unavailable`.

Then run the bot:

```bash
python -m app.bot
```

Open your bot in Telegram, send `/start`, and paste a message, a link or a screenshot.

Run the tests (no network calls; every external service is mocked):

```bash
pytest
```

## LLM providers

Set `LLM_PROVIDER` and `LLM_MODEL` in `.env`:

| `LLM_PROVIDER` | Key | `LLM_MODEL` | Notes |
|---|---|---|---|
| `claude` (default) | `ANTHROPIC_API_KEY` | optional, default `claude-sonnet-5-5` | anthropic SDK. Optional server-side refusal fallback (`CLAUDE_REFUSAL_FALLBACK`) |
| `openai` | `OPENAI_API_KEY` | required | openai SDK, JSON mode. `OPENAI_BASE_URL` works with OpenAI-compatible servers |
| `gemini` | `GEMINI_API_KEY` | required | google-genai SDK, JSON response mode |
| `ollama` | none | required | Local server at `OLLAMA_BASE_URL` (default `http://localhost:11434`). Run `ollama pull <model>` first |
| `none` | none | none | Rules only. Screenshots can't be read |

`LLM_VISION_MODEL` optionally sets a separate model for screenshots, for example when your Ollama text model can't read images.

Every adapter implements the same interface:

```python
class LLMProvider(ABC):
    async def judge(self, system_prompt: str, evidence_json: str) -> Verdict: ...
    async def read_image(self, image: bytes, media_type: str = "image/jpeg") -> str: ...
```

Each adapter returns the same pydantic `Verdict` and raises `LLMError` on any failure: network, HTTP error, refusal or safety block, or a reply that isn't valid verdict JSON. The pipeline catches `LLMError` and falls back to the rules. To add a provider, subclass `LLMProvider` in `app/llm/` and register it in `app/llm/__init__.py`.

## Evaluation

`eval/dataset.jsonl` holds one message per line with `id`, `text`, `language` (`en`/`hi`/`te`), `label` (`SCAM`/`SUSPICIOUS`/`SAFE`) and `source`.

```bash
python -m eval.run_eval                                   # provider/model from .env
python -m eval.run_eval --provider openai --model <id>    # override
python -m eval.run_eval --provider none                   # rules-only baseline, free
python -m eval.run_eval --links offline                   # skip network link checks: faster, repeatable
python -m eval.compare                                    # merge all runs: table + F1-vs-cost chart
```

`run_eval` sends each message through the full pipeline, one at a time, and writes `eval/results/<provider>_<date>.json` plus a markdown report. The report covers:

- **Scam recall**: share of SCAM messages the bot warned about (SCAM or SUSPICIOUS). A strict version (exactly SCAM) is shown too.
- **False positive rate on SAFE**: share of SAFE messages it warned about.
- **Precision and F1** for "should warn" (positive = labelled SCAM or SUSPICIOUS).
- **Exact-label accuracy**, overall and per language.
- **Latency**: median and p95, both for the full pipeline and for the LLM call alone.
- **Tokens and cost per 1,000 checks.**
- **Fallback rate**: how often the provider failed and the rules answered instead.

`compare` writes `eval/results/comparison.md` and `eval/results/f1_vs_cost.png`.

Costs come from `eval/prices.toml` (USD per 1M tokens). Check current prices and add the models you test before comparing. Ollama is counted as free.

**Personal data.** The dataset must never contain real phone numbers or names. Mask new rows before adding them, and check the file:

```bash
python -m eval.mask_dataset new_rows.jsonl -o masked.jsonl
python -m eval.mask_dataset --check eval/dataset.jsonl
```

`run_eval` refuses to run on a dataset that fails the check.

> **Note:** the current eval data is synthetic. All 47 messages were written for this project to resemble common Indian scams and genuine bank, OTP and delivery messages. They are not collected from real users, and the labels are the author's judgement. Treat the scores as a sanity check, not a benchmark. Contributions of real, consented and fully masked examples are welcome.

## Results

_To be filled in after testing with real providers._ Dataset: `eval/dataset.jsonl` (47 synthetic messages).

| Provider / model | Scam recall | FPR on SAFE | Precision | F1 | Accuracy (en / hi / te) | Latency median / p95 | Cost per 1k checks |
|---|---|---|---|---|---|---|---|
| none (rules only) | — | — | — | — | — | — | $0 |
| claude / claude-sonnet-5-5 | — | — | — | — | — | — | — |
| openai / _model_ | — | — | — | — | — | — | — |
| gemini / _model_ | — | — | — | — | — | — | — |
| ollama / _model_ | — | — | — | — | — | — | $0 |

<!-- Paste rows from eval/results/comparison.md and add f1_vs_cost.png here. -->

## Privacy

- Images are never written to disk or the database. Only the extracted text is kept, with masking applied.
- Phone numbers and UPI IDs are masked in logs and in the database (last 4 characters kept). Telegram user IDs are not stored.
- The unmasked message text goes to the LLM provider you choose, and URLs go to Google Safe Browsing, WHOIS and the linked sites (HEAD/GET only). With `LLM_PROVIDER=ollama` or `none`, message text stays on your machine.

## Disclaimer

This bot gives a best-effort opinion, not a guarantee. If you have lost money, call **1930** or report at **[cybercrime.gov.in](https://cybercrime.gov.in)** immediately.

## License

[MIT](LICENSE) © 2026 Heron Anand
