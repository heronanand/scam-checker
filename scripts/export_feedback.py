# export_feedback.py: turns pilot checks that users marked 👎 and relabelled into eval dataset rows.
# Text is already masked in the database; it is masked again for names with eval/mask_dataset.py, and any
# row that still fails the masking check is skipped for you to review by hand.
#   python scripts/export_feedback.py --dry-run          # show what would be added
#   python scripts/export_feedback.py                    # append new rows to eval/dataset.jsonl
#   python scripts/export_feedback.py --db data/checks.db --out eval/pilot.jsonl
# Re-running is safe: rows whose id (pilot_<check id>) is already in the output file are skipped.
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

from app.extractor import detect_language  # noqa: E402
from app.storage import Storage  # noqa: E402
from eval.mask_dataset import find_unmasked, mask_text, read_jsonl  # noqa: E402

SOURCE = "pilot feedback"


def build_rows(corrected: list[dict]) -> tuple[list[dict], list[str]]:
    """(rows ready for the dataset, warnings for rows that were skipped)."""
    rows, skipped = [], []
    for c in corrected:
        row_id = f"pilot_{c['id']}"
        text = mask_text(c["masked_text"]).strip()
        problems = find_unmasked(text)
        if problems:
            skipped.append(f"{row_id}: still looks personal ({'; '.join(problems)}), review by hand")
            continue
        if not text:
            skipped.append(f"{row_id}: empty text")
            continue
        try:
            language = json.loads(c["evidence_json"]).get("language") or detect_language(text)
        except ValueError:
            language = detect_language(text)
        rows.append({"id": row_id, "text": text, "language": language, "label": c["corrected_label"],
                     "source": SOURCE})
    return rows, skipped


def main(argv: list[str] | None = None) -> int:
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser(description="Export 👎-corrected pilot checks as eval dataset rows.")
    ap.add_argument("--db", type=Path, default=Path(os.getenv("DB_PATH") or ROOT / "data" / "checks.db"))
    ap.add_argument("--out", type=Path, default=ROOT / "eval" / "dataset.jsonl")
    ap.add_argument("--dry-run", action="store_true", help="print the rows instead of writing them")
    args = ap.parse_args(argv)

    if not args.db.exists():
        raise SystemExit(f"No database at {args.db}. Set DB_PATH or pass --db.")
    store = Storage(args.db)
    try:
        corrected = store.corrected_checks()
    finally:
        store.close()

    rows, skipped = build_rows(corrected)
    existing = {r["id"] for r in read_jsonl(args.out)} if args.out.exists() else set()
    new = [r for r in rows if r["id"] not in existing]
    for warning in skipped:
        print("skipped", warning)
    if args.dry_run:
        for r in new:
            print(json.dumps(r, ensure_ascii=False))
        print(f"{len(new)} new row(s) would be added to {args.out} ({len(rows) - len(new)} already there).")
        return 0
    if new:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        prefix = ""
        if args.out.exists() and args.out.stat().st_size and not args.out.read_bytes().endswith(b"\n"):
            prefix = "\n"
        with args.out.open("a", encoding="utf-8") as f:
            f.write(prefix + "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in new))
    print(f"Added {len(new)} row(s) to {args.out} ({len(rows) - len(new)} already there, {len(skipped)} skipped).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
