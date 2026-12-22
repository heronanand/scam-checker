# storage.py: SQLite log of every check. Only masked text and masked evidence are stored; images never are.
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .extractor import mask_text, mask_value
from .models import Evidence, Verdict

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
)
"""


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
        self.conn.execute(SCHEMA)
        self.conn.commit()

    def save_check(self, evidence: Evidence, verdict: Verdict) -> int:
        cur = self.conn.execute(
            "INSERT INTO checks (created_at, input_type, masked_text, evidence_json, verdict, confidence, reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                evidence.input_type,
                mask_text(evidence.text),
                json.dumps(masked_evidence(evidence), ensure_ascii=False),
                verdict.verdict,
                verdict.confidence,
                mask_text(verdict.reason),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def close(self) -> None:
        self.conn.close()
