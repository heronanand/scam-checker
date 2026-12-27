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
- **Privacy by default.**
  - OTPs, card and account numbers, Aadhaar, PAN, CVVs and passwords are hidden before any LLM call or database write.
  - A received OTP gets a warning and is never analysed or stored.
  - Screenshots are never stored.
  - Phone numbers and UPI IDs are masked in logs and the database.
  - Stored checks are deleted after 30 days.
- **Rate limited** to 20 checks per user per hour.
- **Pilot-ready.**
  - 👍/👎 buttons under every verdict. After 👎, the bot asks what the message really was.
  - `/forget` deletes a user's data.
  - Admin-only `/stats`.
  - A script turns corrected checks into eval data.
- **Evaluation tooling.** Compare providers on recall, false positives, F1, latency and cost per 1,000 checks.
- **Docker image** for running it on a small cloud server.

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
| `app/bot.py` | Telegram handlers (`/start`, `/help`, `/forget`, `/stats`, text, photos, 👍/👎 buttons), rate limiting, reply text in en/hi/te |
| `app/pipeline.py` | Runs one check end to end and returns the verdict, evidence, latency and token usage |
| `app/extractor.py` | Regex extraction, language detection, masking helpers |
| `app/patterns.py` | Weighted rules for common Indian scam types |
| `app/link_checker.py` | Redirect expansion, Safe Browsing v4, WHOIS, look-alike detection |
| `app/verdict.py` | System prompt, evidence formatting, rule-based fallback |
| `app/llm/` | One adapter per provider behind a shared `LLMProvider` interface |
| `app/storage.py` | SQLite: checks (masked) and feedback; `/forget` and `/stats` queries; upgrades older databases in place |
| `app/redact.py` | Hides OTPs, card / account numbers, Aadhaar, PAN, CVV and passwords before any LLM call or DB write; detects received OTPs |
| `app/privacy.py` | Keyed hash of Telegram user ids, so no raw ids are stored |
| `app/pricing.py` | Token prices from `eval/prices.toml`, shared by `/stats` and the eval |
| `eval/` | Dataset, masking script, eval runner, comparison table and chart |
| `scripts/export_feedback.py` | Turns 👎-corrected pilot checks into eval dataset rows |

## Setup

Requires Python 3.11+.

```bash
git clone <this repo> && cd scam-checker
python -m venv .venv
# Windows:  .venv\Scripts\activate      macOS/Linux:  source .venv/bin/activate
pip install -r requirements-dev.txt   # bot + tests + eval tools (the bot alone needs requirements.txt)
cp .env.example .env                  # Windows: copy .env.example .env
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

## Running a pilot

Features for testing with real users:

| Feature | What it does |
|---|---|
| 👍 / 👎 buttons | Shown under every verdict. 👎 asks *"What was it really?"* with **SCAM / SUSPICIOUS / SAFE** buttons. Feedback goes into a `feedback` table linked to the check id. Users can only rate their own checks, and can change their answer. |
| Privacy note on `/start` | Tells users what is stored (masked text and verdict only), that the bot is a helper and not a guarantee, and how to delete their data. Available in English, Hindi and Telugu. |
| `/forget` | Deletes all of that user's checks and their feedback. |
| `/stats` | Admin only (`ADMIN_USER_ID`). Shows checks today and in total, unique users, 👍 rate, verdict split, median latency, how often the LLM fell back to rules, and estimated cost. "Today" means today in India time. |

**How `/forget` works without storing Telegram ids.** Each check is stored with an HMAC-SHA256 of the user's id, not the id itself. A plain hash wouldn't be enough: Telegram ids are short numbers that could be brute-forced. The key comes from `USER_HASH_SECRET`, or is created once at `data/.user_hash_secret`. Keep that key: if it changes, `/forget` can't find older checks. Checks saved before this feature have no owner, so `/forget` doesn't touch them.

**Find your `ADMIN_USER_ID`:** message [@userinfobot](https://t.me/userinfobot) on Telegram. It's a number, not your @username.

**Turn feedback into eval data.** Checks that users marked 👎 and relabelled can become dataset rows with `source: "pilot feedback"`:

```bash
python scripts/export_feedback.py --dry-run   # preview
python scripts/export_feedback.py             # append new rows to eval/dataset.jsonl (re-running is safe)
```

The text is already masked in the database. The script also masks names, and skips any row that still fails the masking check. **Read the rows before committing them.** The repo is public, and `/forget` can't remove text that has already been exported. To keep pilot data private, use `--out eval/pilot.jsonl` and don't commit that file.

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

## Running on a small cloud server

The bot uses long polling: it connects out to Telegram, so it needs **no open ports, domain or HTTPS certificate**. The smallest VM most cloud providers offer is enough when you use a hosted LLM (Claude, OpenAI or Gemini), for example 1 vCPU and 1 GB RAM on Ubuntu. Running Ollama needs a much bigger machine, ideally with a GPU.

**Quick way (one command).** On a fresh Debian or Ubuntu server, such as a free Google Cloud `e2-micro` in `us-central1` with a 30 GB *standard* disk, upload your `.env` to the home folder and run:

```bash
curl -fsSL https://raw.githubusercontent.com/heronanand/scam-checker/main/scripts/setup_server.sh | bash
```

[`scripts/setup_server.sh`](scripts/setup_server.sh) adds swap, installs Git and Docker, fixes Windows line endings in `.env`, builds the image and starts the bot with automatic restarts. Run it again to update. The manual steps below do the same thing.

**1. Install Docker** on the server (Ubuntu):

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER   # log out and back in afterwards
```

**2. Get the code and configure it:**

```bash
git clone https://github.com/heronanand/scam-checker.git && cd scam-checker
cp .env.example .env && nano .env    # bot token, LLM provider and key, ADMIN_USER_ID
chmod 600 .env
```

**3. Build and start it:**

```bash
docker build -t scam-checker .
docker run -d --name scam-checker --restart unless-stopped \
  --env-file .env -v scam-data:/app/data scam-checker
docker logs -f scam-checker          # Ctrl+C stops following the logs, not the bot
```

`--restart unless-stopped` brings the bot back after crashes and server reboots. The `scam-data` volume holds the database and the user-hash key, so rebuilding the image doesn't lose them. Use a named volume as shown: the container runs as a non-root user, and a bind-mounted host folder may not be writable for it.

**Update to a new version:**

```bash
git pull && docker build -t scam-checker . && docker rm -f scam-checker
docker run -d --name scam-checker --restart unless-stopped --env-file .env -v scam-data:/app/data scam-checker
```

**Back up the database** (run it regularly, e.g. from cron):

```bash
docker run --rm -v scam-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/scam-data-$(date +%F).tar.gz -C /data .
```

**Export pilot feedback on the server.** The image doesn't include the scripts, so mount them. The rows are written into the data volume and then copied out:

```bash
docker run --rm --env-file .env -v scam-data:/app/data \
  -v "$PWD/scripts":/app/scripts:ro -v "$PWD/eval":/app/eval:ro \
  scam-checker python scripts/export_feedback.py --out /app/data/pilot.jsonl
docker run --rm -v scam-data:/data -v "$PWD":/out alpine cp /data/pilot.jsonl /out/
```

Review `pilot.jsonl`, then append the rows you want to `eval/dataset.jsonl`.

Only run one copy of the bot per token. Two copies polling the same token will fight over updates.

## Privacy

**Secrets are hidden first** (`app/redact.py`). Before any LLM call or database write, these become `[hidden]`:

| Hidden | How it's recognised |
|---|---|
| OTPs | 4–8 digit codes (or `123-456`) near words like OTP, code, PIN, password, verification, in English, Hindi and Telugu. Postal "PIN code" is ignored |
| Card numbers | 13–19 digits passing the Luhn checksum, or near the word "card" |
| CVV | 3–4 digits after CVV / CVC / security code |
| Bank account numbers | 9–18 digits after A/c, account number, खाता, ఖాతా, or next to an IFSC code |
| IFSC | Only when an account number is in the same message; on its own it's a public branch code |
| Aadhaar | 12 digits passing the Verhoeff checksum, or near the word Aadhaar / आधार / ఆధార్ |
| PAN | `ABCDE1234F` format with a valid holder-type letter, or near the word PAN |
| Passwords | The value after password / PIN / MPIN when it contains a digit or follows `:` or `=` |

Links, sender names, amounts, phone numbers and UPI handles are kept, because the verdict needs them. A UPI handle that is itself an account number keeps only its bank part (`[hidden]@sbi`). The LLM is told what kinds of secret were hidden.

**Received OTPs are never processed.** A message that looks like an OTP the user received (an OTP word and a code, with nobody asking for it) gets this reply in the user's language: *"Never share OTPs or PINs with anyone, including me. If someone asked you for this code, it is a scam."* It is not sent to the LLM and not stored. A message *asking* for an OTP is still checked normally, with the code hidden, and flagged.

**Retention.** Stored checks and their feedback are deleted after `RETENTION_DAYS` (default 30). The cleanup runs at startup and once a day. `/forget` deletes a user's checks immediately. Rows already exported to `eval/` with `scripts/export_feedback.py` are not covered, so review them before committing.

**Also:**
- Images are never written to disk or the database. Only the extracted text is kept, with the steps above applied.
- Phone numbers and UPI IDs are masked in logs and in the database (last 4 characters kept).
- Telegram user ids are never stored. Checks are linked to a keyed hash of the id, so `/forget` can delete them.
- `/stats` shows only totals, never message text.
- After redaction, the message text goes to the LLM provider you choose, and URLs go to Google Safe Browsing, WHOIS and the linked sites (HEAD/GET only). With `LLM_PROVIDER=ollama` or `none`, message text stays on your machine.

**Limits.** Redaction is pattern-based. It can miss a secret written in an unusual way (e.g. "my code is four eight two one") and occasionally hides a harmless number. **Screenshots** have to be read by the LLM before redaction can run on the extracted text. So the provider sees the image itself, including any OTP in it, though nothing from it is stored unredacted.

## Disclaimer

This bot gives a best-effort opinion, not a guarantee. If you have lost money, call **1930** or report at **[cybercrime.gov.in](https://cybercrime.gov.in)** immediately.

## License

[MIT](LICENSE) © 2026 Heron Anand
