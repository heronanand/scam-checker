# privacy.py: turns a Telegram user id into a keyed hash (HMAC-SHA256) so /forget can find a user's checks
# without the database ever holding the raw id. A plain hash would not be enough: Telegram ids are short
# numbers that could be brute-forced, so the secret key matters.
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from pathlib import Path

log = logging.getLogger(__name__)

SECRET_FILE_NAME = ".user_hash_secret"


def load_or_create_secret(env_value: str | None, data_dir: Path) -> bytes:
    """USER_HASH_SECRET from .env if set, otherwise a random key kept next to the database (created once).

    Losing or changing the key means existing checks can no longer be matched to their users by /forget.
    """
    if env_value:
        return env_value.encode("utf-8")
    path = data_dir / SECRET_FILE_NAME
    if path.exists():
        return path.read_text(encoding="utf-8").strip().encode("utf-8")
    data_dir.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    path.write_text(key, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    log.info("created new user-hash secret at %s", path)
    return key.encode("utf-8")


class UserHasher:
    def __init__(self, secret: bytes) -> None:
        if len(secret) < 16:
            raise ValueError("user-hash secret must be at least 16 bytes")
        self._secret = secret

    def __call__(self, user_id: int) -> str:
        return hmac.new(self._secret, str(user_id).encode("ascii"), hashlib.sha256).hexdigest()
