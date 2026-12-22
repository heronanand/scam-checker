# metrics.py: scoring for eval runs. Turns per-message results into recall / FPR / precision / F1, per-language
# accuracy, latency percentiles, tokens and cost per 1,000 checks, and renders them as markdown.
#
# Definitions (the bot's job is to WARN, so SUSPICIOUS counts as a warning):
#   warned           = predicted SCAM or SUSPICIOUS
#   scam recall      = share of SCAM-labelled messages that were warned about
#   scam recall (strict) = share of SCAM-labelled messages predicted exactly SCAM
#   FPR on SAFE      = share of SAFE-labelled messages that were warned about
#   precision / F1   = binary "should warn" task: positive = labelled SCAM or SUSPICIOUS
#   accuracy         = exact 3-way label match (overall and per language)
from __future__ import annotations

import math
import statistics
import tomllib
from pathlib import Path

LABELS = ("SCAM", "SUSPICIOUS", "SAFE")


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


def compute_metrics(items: list[dict], provider: str) -> dict:
    warned = lambda x: x["pred"] != "SAFE"  # noqa: E731
    scams = [i for i in items if i["label"] == "SCAM"]
    safes = [i for i in items if i["label"] == "SAFE"]
    positives = [i for i in items if i["label"] != "SAFE"]
    tp = sum(1 for i in positives if warned(i))
    fp = sum(1 for i in safes if warned(i))
    precision = _ratio(tp, tp + fp)
    recall_warn = _ratio(tp, len(positives))
    f1 = (2 * precision * recall_warn / (precision + recall_warn)
          if precision is not None and recall_warn is not None and (precision + recall_warn) > 0 else None)

    per_language = {}
    for lang in sorted({i["language"] for i in items}):
        rows = [i for i in items if i["language"] == lang]
        per_language[lang] = {"n": len(rows), "accuracy": _ratio(sum(i["pred"] == i["label"] for i in rows), len(rows))}

    confusion = {label: {pred: sum(1 for i in items if i["label"] == label and i["pred"] == pred) for pred in LABELS}
                 for label in LABELS}

    n = len(items)
    total_ms = [i["total_ms"] for i in items]
    llm_ms = [i["llm_ms"] for i in items]
    costs = [i.get("cost_usd") for i in items]
    known_cost = n > 0 and all(c is not None for c in costs)
    return {
        "n": n,
        "scam_recall": _ratio(sum(1 for i in scams if warned(i)), len(scams)),
        "scam_recall_strict": _ratio(sum(1 for i in scams if i["pred"] == "SCAM"), len(scams)),
        "fpr_safe": _ratio(fp, len(safes)),
        "precision": precision,
        "recall_warn": recall_warn,
        "f1": f1,
        "accuracy": _ratio(sum(i["pred"] == i["label"] for i in items), n),
        "per_language": per_language,
        "confusion": confusion,
        "latency_ms": {"median": statistics.median(total_ms) if total_ms else None, "p95": percentile(total_ms, 95)},
        "llm_latency_ms": {"median": statistics.median(llm_ms) if llm_ms else None, "p95": percentile(llm_ms, 95)},
        "tokens_per_1k": {
            "input": 1000 * sum(i["input_tokens"] for i in items) / n if n else 0,
            "output": 1000 * sum(i["output_tokens"] for i in items) / n if n else 0,
        },
        "cost_per_1k_usd": 1000 * sum(costs) / n if known_cost else None,
        # share of checks where the provider failed and the rule-based verdict was used instead
        "fallback_rate": (_ratio(sum(1 for i in items if i["source"] == "rules"), n) if provider != "none" else None),
    }


# ---------- prices ----------

def load_prices(path: Path) -> dict:
    if not path.exists():
        return {}
    with path.open("rb") as f:
        return tomllib.load(f)


def price_for(prices: dict, provider: str, model: str | None) -> dict | None:
    """{"input": usd_per_1M, "output": usd_per_1M} or None if not configured. "*" matches any model."""
    if provider == "none":
        return {"input": 0.0, "output": 0.0}
    table = prices.get(provider) or {}
    entry = table.get(model or "") or table.get("*")
    if not entry or "input" not in entry or "output" not in entry:
        return None
    return {"input": float(entry["input"]), "output": float(entry["output"])}


def cost_usd(price: dict | None, input_tokens: int, output_tokens: int) -> float | None:
    if price is None:
        return None
    return (input_tokens * price["input"] + output_tokens * price["output"]) / 1_000_000


# ---------- markdown ----------

def fmt_pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def fmt_ms(x: float | None) -> str:
    return "n/a" if x is None else f"{x:,.0f} ms"


def fmt_usd(x: float | None) -> str:
    return "n/a" if x is None else f"${x:,.4f}" if x < 1 else f"${x:,.2f}"


def fmt_num(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def render_markdown(result: dict) -> str:
    m = result["metrics"]
    lines = [
        f"# Eval: {result['provider']} / {result['model'] or 'rules only'}",
        "",
        f"Date: {result['date']} · Dataset: `{result['dataset']}` ({m['n']} messages) · Link checks: {result['links']}",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Scam recall (warned) | {fmt_pct(m['scam_recall'])} |",
        f"| Scam recall (strict, predicted SCAM) | {fmt_pct(m['scam_recall_strict'])} |",
        f"| False positive rate on SAFE | {fmt_pct(m['fpr_safe'])} |",
        f"| Precision (should warn) | {fmt_pct(m['precision'])} |",
        f"| F1 (should warn) | {fmt_num(m['f1'])} |",
        f"| Exact-label accuracy | {fmt_pct(m['accuracy'])} |",
        f"| Latency, full pipeline (median / p95) | {fmt_ms(m['latency_ms']['median'])} / {fmt_ms(m['latency_ms']['p95'])} |",
        f"| Latency, LLM only (median / p95) | {fmt_ms(m['llm_latency_ms']['median'])} / {fmt_ms(m['llm_latency_ms']['p95'])} |",
        f"| Tokens per 1,000 checks (in / out) | {m['tokens_per_1k']['input']:,.0f} / {m['tokens_per_1k']['output']:,.0f} |",
        f"| Cost per 1,000 checks | {fmt_usd(m['cost_per_1k_usd'])} |",
        f"| Fell back to rules | {fmt_pct(m['fallback_rate'])} |",
        "",
        "## Accuracy by language",
        "",
        "| Language | Messages | Accuracy |",
        "|---|---|---|",
        *[f"| {lang} | {v['n']} | {fmt_pct(v['accuracy'])} |" for lang, v in m["per_language"].items()],
        "",
        "## Confusion matrix (rows = label, columns = prediction)",
        "",
        "| | SCAM | SUSPICIOUS | SAFE |",
        "|---|---|---|---|",
        *[f"| **{label}** | " + " | ".join(str(m["confusion"][label][p]) for p in LABELS) + " |" for label in LABELS],
    ]
    wrong = [i for i in result["items"] if i["pred"] != i["label"]]
    if wrong:
        lines += ["", "## Misclassified", "", "| id | language | label | prediction | source |", "|---|---|---|---|---|"]
        lines += [f"| {i['id']} | {i['language']} | {i['label']} | {i['pred']} | {i['source']} |" for i in wrong]
    if m["cost_per_1k_usd"] is None:
        lines += ["", f"_No price for `{result['provider']}` / `{result['model']}` in the prices file, so cost is n/a._"]
    return "\n".join(lines) + "\n"
