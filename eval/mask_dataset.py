# mask_dataset.py: removes real-looking phone numbers and personal names from an eval dataset (JSONL).
#   Mask:  python -m eval.mask_dataset raw.jsonl -o eval/dataset.jsonl
#   Check: python -m eval.mask_dataset --check eval/dataset.jsonl   (exit code 1 if anything is left unmasked)
# Phones become e.g. "98XXXXXX70" (the way Indian bank SMS mask numbers). Names become "[NAME]" in prose and
# "user" inside UPI IDs, e-mails and handles. Name detection is a heuristic (titles, "my name is", a list of
# common Indian names), so always read the output before committing it.
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.extractor import LANDLINE_RE, MOBILE_RE, TOLL_FREE_RE  # noqa: E402

COMMON_NAMES = {
    # first names
    "aarav", "abhishek", "aditya", "ajay", "akash", "amit", "anand", "anil", "anita", "anjali", "ankit", "ankita",
    "arjun", "arun", "deepak", "divya", "ganesh", "gaurav", "geeta", "harish", "karthik", "kavita", "kiran",
    "krishna", "lakshmi", "mahesh", "manish", "manoj", "meena", "mohan", "naveen", "neha", "nikhil", "pooja",
    "prakash", "pradeep", "priya", "priyanka", "rahul", "raju", "rajesh", "rakesh", "ramesh", "ravi", "rohit",
    "sachin", "sandeep", "sanjay", "santosh", "sita", "srinivas", "sunil", "suresh", "sunita", "swati", "venkat",
    "vijay", "vikram", "vinod", "vivek",
    # surnames
    "agarwal", "bhat", "chopra", "das", "gupta", "iyer", "jain", "joshi", "kapoor", "khan", "kumar", "mehta",
    "mishra", "nair", "patel", "pillai", "rao", "reddy", "shah", "sharma", "singh", "tiwari", "verma", "yadav",
}
TITLES = r"Mr|Mrs|Ms|Miss|Shri|Smt|Sri|Dr|Inspector|Officer|Constable|Madam|Sir"
_TITLE_NAME_RE = re.compile(rf"\b({TITLES})\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)")
_INTRO_RE = re.compile(r"\b((?:[Mm]y name is|[Tt]his is|I am|I'm|[Ii]s this))\s+(?!(?:" + TITLES + r")\b)([A-Z][a-z]+)")
_NAME_RE = re.compile(r"(?<![A-Za-z])(" + "|".join(sorted(COMMON_NAMES, key=len, reverse=True)) + r")(?![A-Za-z])",
                      re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@([\w-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
_HANDLE_CHARS = set("._-@/:0123456789")
PHONE_RES = (MOBILE_RE, TOLL_FREE_RE, LANDLINE_RE)


def mask_phone(match: re.Match) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    return digits[:2] + "X" * (len(digits) - 4) + digits[-2:]


def mask_names(text: str) -> str:
    text = _TITLE_NAME_RE.sub(lambda m: f"{m.group(1)} [NAME]", text)
    text = _INTRO_RE.sub(lambda m: f"{m.group(1)} [NAME]", text)

    def repl(m: re.Match) -> str:
        before = text[m.start() - 1] if m.start() > 0 else " "
        after = text[m.end()] if m.end() < len(text) else " "
        in_handle = before in _HANDLE_CHARS or after in _HANDLE_CHARS
        return "user" if in_handle else "[NAME]"

    return _NAME_RE.sub(repl, text)


def mask_text(text: str) -> str:
    text = _EMAIL_RE.sub(lambda m: "user@" + m.group(0).split("@", 1)[1], text)
    for rx in PHONE_RES:
        text = rx.sub(mask_phone, text)
    return mask_names(text)


def find_unmasked(text: str) -> list[str]:
    """Anything that still looks like a phone number or a known personal name."""
    problems = [f"phone {m.group(0)!r}" for rx in PHONE_RES for m in rx.finditer(text)]
    problems += [f"name {m.group(0)!r}" for m in _NAME_RE.finditer(text)]
    problems += [f"name {m.group(2)!r}" for m in _TITLE_NAME_RE.finditer(text) if m.group(2) != "NAME"]
    return problems


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise SystemExit(f"{path}:{n}: invalid JSON ({e})")
    return rows


def check_rows(rows: list[dict]) -> list[str]:
    return [f"{row.get('id', i)}: {p}" for i, row in enumerate(rows) for p in find_unmasked(row.get("text", ""))]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mask phone numbers and personal names in an eval dataset (JSONL).")
    ap.add_argument("input", type=Path)
    ap.add_argument("-o", "--output", type=Path, help="write masked JSONL here (default: overwrite input)")
    ap.add_argument("--check", action="store_true", help="only report unmasked phones / names")
    args = ap.parse_args(argv)
    rows = read_jsonl(args.input)
    if args.check:
        problems = check_rows(rows)
        for p in problems:
            print(p)
        print(f"{len(rows)} rows checked, {len(problems)} problem(s).")
        return 1 if problems else 0
    for row in rows:
        row["text"] = mask_text(row["text"])
    out = args.output or args.input
    out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    left = check_rows(rows)
    print(f"Masked {len(rows)} rows -> {out}. {len(left)} item(s) still need a manual look.")
    for p in left:
        print("  " + p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
