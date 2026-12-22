# storage.py: SQLite log of every check plus user feedback. Only masked text and masked evidence are stored;
# images and raw Telegram ids never are (users are identified by a keyed hash, see privacy.py).
from __future__ import annotations

import json
import sqlite3
import statistics
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .extractor import mask_text, mask_value
from .models import Evidence, Verdict
from .pricing import cost_usd, price_for

IST = timezone(timedelta(hours=5, minutes=30))  # "today" in /stats means today in India
LABELS = ("SCAM", "SUSPICIOUS", "SAFE")

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    input_type TEXT NOT NULL,
    masked_text TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id INTEGER NOT NULL UNIQUE REFERENCES checks(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    rating TEXT NOT NULL CHECK (rating IN ('up', 'down')),
    corrected_label TEXT CHECK (corrected_label IN ('SCAM', 'SUSPICIOUS', 'SAFE'))
);
"""

# Columns added after the first release; added in place to existing databases (old rows get NULL).
CHECK_COLUMNS = {
    "user_hash": "TEXT",
    "provider": "TEXT",
    "model": "TEXT",
    "source": "TEXT",
    "latency_ms": "REAL",
    "input_tokens": "INTEGER",
    "output_tokens": "INTEGER",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def masked_evidence(evidence: Evidence) -> dict:
    """Evidence as a dict with phone numbers and UPI IDs masked everywhere they appear."""
    data = evidence.model_dump()
    data["text"] = mask_text(evidence.text)
    data["phones"] = [mask_value(p) for p in evidence.phones]
    data["upi_ids"] = [mask_value(u) for u in evidence.upi_ids]
    for hit in data["pattern_hits"]:
        hit["matched"] = mask_text(hit["matched"])
    return data


class Storage:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._lock = threading.Lock()  # handlers run concurrently via asyncio.to_thread
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        existing = {row["name"] for row in self.conn.execute("PRAGMA table_info(checks)")}
        for name, type_ in CHECK_COLUMNS.items():
            if name not in existing:
                self.conn.execute(f"ALTER TABLE checks ADD COLUMN {name} {type_}")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_checks_user ON checks(user_hash)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_checks_created ON checks(created_at)")
        self.conn.commit()

    # ---------- checks ----------

    def save_check(self, evidence: Evidence, verdict: Verdict, *, user_hash: str | None = None,
                   provider: str | None = None, model: str | None = None, latency_ms: float | None = None,
                   input_tokens: int = 0, output_tokens: int = 0, created_at: str | None = None) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO checks (created_at, input_type, masked_text, evidence_json, verdict, confidence, reason, "
                "user_hash, provider, model, source, latency_ms, input_tokens, output_tokens) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    created_at or _now(),
                    evidence.input_type,
                    mask_text(evidence.text),
                    json.dumps(masked_evidence(evidence), ensure_ascii=False),
                    verdict.verdict,
                    verdict.confidence,
                    mask_text(verdict.reason),
                    user_hash, provider, model, verdict.source, latency_ms, input_tokens, output_tokens,
                ),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def check_owner(self, check_id: int) -> str | None:
        row = self.conn.execute("SELECT user_hash FROM checks WHERE id = ?", (check_id,)).fetchone()
        return row["user_hash"] if row else None

    def delete_older_than(self, days: int, now: datetime | None = None) -> int:
        """Retention: delete checks (and their feedback, via cascade) older than `days`. Returns the number deleted."""
        cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock:
            cur = self.conn.execute("DELETE FROM checks WHERE created_at < ?", (cutoff,))
            self.conn.commit()
            return cur.rowcount

    def forget_user(self, user_hash: str) -> int:
        """Delete every check (and its feedback, via cascade) made by this user. Returns the number deleted."""
        with self._lock:
            cur = self.conn.execute("DELETE FROM checks WHERE user_hash = ?", (user_hash,))
            self.conn.commit()
            return cur.rowcount

    # ---------- feedback ----------

    def set_rating(self, check_id: int, rating: str) -> None:
        """👍 / 👎 on a check. Re-rating replaces the earlier rating; 👍 clears any corrected label."""
        if rating not in ("up", "down"):
            raise ValueError(rating)
        with self._lock:
            self.conn.execute(
                "INSERT INTO feedback (check_id, created_at, updated_at, rating) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(check_id) DO UPDATE SET rating = excluded.rating, updated_at = excluded.updated_at, "
                "corrected_label = CASE WHEN excluded.rating = 'up' THEN NULL ELSE corrected_label END",
                (check_id, _now(), _now(), rating),
            )
            self.conn.commit()

    def set_corrected_label(self, check_id: int, label: str) -> None:
        if label not in LABELS:
            raise ValueError(label)
        with self._lock:
            self.conn.execute(
                "INSERT INTO feedback (check_id, created_at, updated_at, rating, corrected_label) "
                "VALUES (?, ?, ?, 'down', ?) ON CONFLICT(check_id) DO UPDATE SET rating = 'down', "
                "corrected_label = excluded.corrected_label, updated_at = excluded.updated_at",
                (check_id, _now(), _now(), label),
            )
            self.conn.commit()

    def get_feedback(self, check_id: int) -> dict | None:
        row = self.conn.execute("SELECT rating, corrected_label FROM feedback WHERE check_id = ?", (check_id,)).fetchone()
        return dict(row) if row else None

    def corrected_checks(self) -> list[dict]:
        """Checks a user marked 👎 and relabelled, for turning into eval rows."""
        rows = self.conn.execute(
            "SELECT c.id, c.created_at, c.masked_text, c.evidence_json, c.verdict, f.corrected_label "
            "FROM checks c JOIN feedback f ON f.check_id = c.id "
            "WHERE f.rating = 'down' AND f.corrected_label IS NOT NULL ORDER BY c.id"
        ).fetchall()
        return [dict(r) for r in rows]

    # ---------- stats ----------

    def stats(self, prices: dict, now: datetime | None = None) -> dict:
        now = now or datetime.now(timezone.utc)
        start_today = (now.astimezone(IST).replace(hour=0, minute=0, second=0, microsecond=0)
                       .astimezone(timezone.utc).isoformat(timespec="seconds"))
        q = lambda sql, *args: self.conn.execute(sql, args).fetchone()[0]  # noqa: E731

        def cost_since(since: str) -> tuple[float, int]:
            total, unpriced = 0.0, 0
            for r in self.conn.execute(
                "SELECT provider, model, COUNT(*) AS n, SUM(COALESCE(input_tokens, 0)) AS tin, "
                "SUM(COALESCE(output_tokens, 0)) AS tout FROM checks WHERE created_at >= ? GROUP BY provider, model",
                (since,),
            ):
                c = cost_usd(price_for(prices, r["provider"], r["model"]), r["tin"], r["tout"])
                if c is None:
                    unpriced += r["n"]
                else:
                    total += c
            return total, unpriced

        latencies = [r[0] for r in self.conn.execute("SELECT latency_ms FROM checks WHERE latency_ms IS NOT NULL")]
        up = q("SELECT COUNT(*) FROM feedback WHERE rating = 'up'")
        down = q("SELECT COUNT(*) FROM feedback WHERE rating = 'down'")
        llm_checks = q("SELECT COUNT(*) FROM checks WHERE provider IS NOT NULL AND provider != 'none'")
        cost_total, unpriced_total = cost_since("")
        cost_today, _ = cost_since(start_today)
        return {
            "checks_today": q("SELECT COUNT(*) FROM checks WHERE created_at >= ?", start_today),
            "checks_total": q("SELECT COUNT(*) FROM checks"),
            "users_today": q("SELECT COUNT(DISTINCT user_hash) FROM checks WHERE created_at >= ?", start_today),
            "users_total": q("SELECT COUNT(DISTINCT user_hash) FROM checks"),
            "verdicts": {v: q("SELECT COUNT(*) FROM checks WHERE verdict = ?", v) for v in LABELS},
            "feedback_up": up,
            "feedback_down": down,
            "thumbs_up_rate": up / (up + down) if up + down else None,
            "corrected": q("SELECT COUNT(*) FROM feedback WHERE corrected_label IS NOT NULL"),
            "median_latency_ms": statistics.median(latencies) if latencies else None,
            "fallback_rate": (q("SELECT COUNT(*) FROM checks WHERE provider IS NOT NULL AND provider != 'none' "
                                "AND source = 'rules'") / llm_checks if llm_checks else None),
            "cost_today_usd": cost_today,
            "cost_total_usd": cost_total,
            "unpriced_checks": unpriced_total,
        }

    def close(self) -> None:
        self.conn.close()
