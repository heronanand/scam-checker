# run_eval.py: runs every message in eval/dataset.jsonl through the full scam-checker pipeline with one LLM
# provider and writes eval/results/<provider>_<date>.json plus a markdown report (.md) next to it.
#   python -m eval.run_eval                                  # provider and model from .env
#   python -m eval.run_eval --provider openai --model <model-id>
#   python -m eval.run_eval --provider none                  # rules only, no LLM
#   python -m eval.run_eval --links offline                  # skip network link checks (faster, repeatable)
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from datetime import date
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import PROVIDERS, ConfigError, load_settings  # noqa: E402
from app.link_checker import LinkChecker  # noqa: E402
from app.llm import LLMProvider, get_provider  # noqa: E402
from app.pipeline import Pipeline  # noqa: E402
from eval.mask_dataset import check_rows, read_jsonl  # noqa: E402
from eval.metrics import compute_metrics, cost_usd, load_prices, price_for, render_markdown  # noqa: E402

EVAL_DIR = Path(__file__).resolve().parent
REQUIRED_FIELDS = ("id", "text", "language", "label", "source")


def load_dataset(path: Path, allow_unmasked: bool = False) -> list[dict]:
    rows = read_jsonl(path)
    errors = []
    for n, row in enumerate(rows, 1):
        missing = [f for f in REQUIRED_FIELDS if f not in row]
        if missing:
            errors.append(f"row {n}: missing {', '.join(missing)}")
        elif row["label"] not in ("SCAM", "SUSPICIOUS", "SAFE"):
            errors.append(f"row {n} ({row['id']}): label must be SCAM, SUSPICIOUS or SAFE")
        elif row["language"] not in ("en", "hi", "te"):
            errors.append(f"row {n} ({row['id']}): language must be en, hi or te")
    ids = [r.get("id") for r in rows]
    if len(ids) != len(set(ids)):
        errors.append("ids are not unique")
    if errors:
        raise SystemExit(f"{path}: invalid dataset:\n  " + "\n  ".join(errors))
    unmasked = check_rows(rows)
    if unmasked and not allow_unmasked:
        raise SystemExit(f"{path} has unmasked phone numbers or names. Run "
                         f"`python -m eval.mask_dataset {path}` first.\n  " + "\n  ".join(unmasked[:10]))
    return rows


async def run_eval(rows: list[dict], provider: LLMProvider | None, provider_name: str, model: str | None,
                   links: LinkChecker | None, prices: dict, dataset_name: str) -> dict:
    """Run each row through the pipeline one at a time (so latency and token counts are per message)."""
    pipeline = Pipeline(provider, links, storage=None)  # eval runs are never written to the bot's database
    price = price_for(prices, provider_name, model)
    items = []
    try:
        for n, row in enumerate(rows, 1):
            result = await pipeline.check_text(row["text"], "text")
            v = result.verdict
            items.append({
                "id": row["id"], "language": row["language"], "label": row["label"], "source_dataset": row["source"],
                "pred": v.verdict, "confidence": v.confidence, "source": v.source, "reason": v.reason,
                "total_ms": round(result.total_ms, 1), "llm_ms": round(result.llm_ms, 1),
                "input_tokens": result.usage.input_tokens, "output_tokens": result.usage.output_tokens,
                "cost_usd": cost_usd(price, result.usage.input_tokens, result.usage.output_tokens),
            })
            mark = "ok " if v.verdict == row["label"] else "XX "
            print(f"[{n}/{len(rows)}] {mark}{row['id']}: label={row['label']} pred={v.verdict} ({v.source}, "
                  f"{result.total_ms:,.0f} ms)", flush=True)
    finally:
        await pipeline.aclose()
    return {
        "provider": provider_name,
        "model": model,
        "date": date.today().isoformat(),
        "dataset": dataset_name,
        "links": "live" if links else "offline",
        "price_per_1m_tokens": price,
        "metrics": compute_metrics(items, provider_name),
        "items": items,
    }


def write_results(result: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{result['provider']}_{result['date']}"
    json_path, md_path = out_dir / f"{stem}.json", out_dir / f"{stem}.md"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate the scam-checker pipeline with one LLM provider.")
    ap.add_argument("--provider", choices=PROVIDERS, help="default: LLM_PROVIDER from .env")
    ap.add_argument("--model", help="default: LLM_MODEL from .env")
    ap.add_argument("--dataset", type=Path, default=EVAL_DIR / "dataset.jsonl")
    ap.add_argument("--prices", type=Path, default=EVAL_DIR / "prices.toml")
    ap.add_argument("--out-dir", type=Path, default=EVAL_DIR / "results")
    ap.add_argument("--links", choices=("live", "offline"), default="live",
                    help="live = real redirect / Safe Browsing / WHOIS checks (default); offline = skip them")
    ap.add_argument("--limit", type=int, help="only the first N messages")
    ap.add_argument("--allow-unmasked", action="store_true", help="run even if the masking check fails")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        settings = load_settings(require_telegram=False, provider_override=args.provider, model_override=args.model)
    except ConfigError as e:
        raise SystemExit(str(e))
    rows = load_dataset(args.dataset, args.allow_unmasked)[: args.limit]
    provider = get_provider(settings)
    links = LinkChecker(settings.google_safe_browsing_key) if args.links == "live" else None
    print(f"Evaluating {settings.llm_provider} / {settings.llm_model or 'rules only'} on {len(rows)} messages "
          f"(link checks: {args.links})")
    result = asyncio.run(run_eval(rows, provider, settings.llm_provider, settings.llm_model, links,
                                  load_prices(args.prices), args.dataset.name))
    json_path, md_path = write_results(result, args.out_dir)
    print()
    print(render_markdown(result))
    print(f"Wrote {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
