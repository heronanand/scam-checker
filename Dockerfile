# Dockerfile: small production image for the Telegram bot (long polling, so no ports are exposed).
#   docker build -t scam-checker .
#   docker run -d --name scam-checker --restart unless-stopped --env-file .env -v scam-data:/app/data scam-checker
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DB_PATH=/app/data/checks.db

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Only what the bot needs at runtime: the app and the price list used by /stats.
COPY app/ app/
COPY eval/prices.toml eval/prices.toml

# Run as an unprivileged user; /app/data holds the SQLite database and the user-hash key (mount a volume here).
RUN useradd --create-home --uid 10001 bot && mkdir -p /app/data && chown bot:bot /app/data
USER bot
VOLUME ["/app/data"]

CMD ["python", "-m", "app.bot"]
