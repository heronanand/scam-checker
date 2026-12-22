# test_eval.py: eval tooling: dataset masking, metric maths, an end-to-end rules-only run, and the comparison
# table + chart.
import asyncio
import json
from pathlib import Path

import pytest

from eval import compare, mask_dataset, run_eval
from eval.metrics import compute_metrics, cost_usd, load_prices, percentile, price_for, render_markdown

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "eval" / "dataset.jsonl"


# ---------- masking ----------

@pytest.mark.parametrize("raw,expected", [
    ("Call 9876543210 now", "Call 98XXXXXX10 now"),
    ("Call +91 98765 43210", "Call 98XXXXXX10"),
    ("Toll free 1800 000 0001", "Toll free 18XXXXXXX01"),
    ("This is Inspector Sharma from CBI", "This is Inspector [NAME] from CBI"),
    ("Hi, my name is Kavya, I am from HR", "Hi, my name is [NAME], I am from HR"),
    ("Is this Ankit? Pay rahul.k@oksbi", "Is this [NAME]? Pay user.k@oksbi"),
    ("Join t.me/hr_priya_tasks", "Join t.me/hr_user_tasks"),
    ("Mail ravi.kumar@gmail.com", "Mail user@gmail.com"),
    ("Pay 9876543210@ybl", "Pay 98XXXXXX10@ybl"),
])
def test_mask_text(raw, expected):
    assert mask_dataset.mask_text(raw) == expected
    assert mask_dataset.find_unmasked(mask_dataset.mask_text(raw)) == []


def test_masking_keeps_scam_signals():
    raw = "Pay fee to kbc.lottery@ybl now: http://sbi-kyc.top Rs 12,500"
    assert mask_dataset.mask_text(raw) == raw


def test_committed_dataset_has_no_unmasked_phones_or_names():
    rows = mask_dataset.read_jsonl(DATASET)
    assert mask_dataset.check_rows(rows) == []


def test_mask_cli_check_and_fix(tmp_path, capsys):
    f = tmp_path / "d.jsonl"
    f.write_text(json.dumps({"id": "a", "text": "Call Priya on 9876543210"}) + "\n", encoding="utf-8")
    assert mask_dataset.main(["--check", str(f)]) == 1
    assert mask_dataset.main([str(f)]) == 0
    assert mask_dataset.main(["--check", str(f)]) == 0
    assert "98XXXXXX10" in f.read_text(encoding="utf-8")


# ---------- dataset ----------

def test_dataset_is_valid_and_balanced():
    rows = run_eval.load_dataset(DATASET)
    labels = {r["label"] for r in rows}
    langs = {r["language"] for r in rows}
    assert labels == {"SCAM", "SUSPICIOUS", "SAFE"} and langs == {"en", "hi", "te"}


def test_dataset_validation_errors(tmp_path):
    f = tmp_path / "d.jsonl"
    f.write_text(json.dumps({"id": "a", "text": "x", "language": "en", "label": "FRAUD", "source": "s"}) + "\n",
                 encoding="utf-8")
    with pytest.raises(SystemExit, match="label must be"):
        run_eval.load_dataset(f)
    f.write_text(json.dumps({"id": "a", "text": "call 9876543210", "language": "en", "label": "SCAM",
                             "source": "s"}) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="unmasked"):
        run_eval.load_dataset(f)


# ---------- metrics ----------

def item(label, pred, lang="en", ms=100.0, tin=1000, tout=100, source="llm", cost=0.001):
    return {"id": f"{label}-{pred}", "label": label, "pred": pred, "language": lang, "total_ms": ms, "llm_ms": ms / 2,
            "input_tokens": tin, "output_tokens": tout, "source": source, "cost_usd": cost}


def test_metrics_definitions():
    items = [
        item("SCAM", "SCAM"), item("SCAM", "SUSPICIOUS"), item("SCAM", "SAFE"), item("SCAM", "SCAM", "hi"),
        item("SAFE", "SAFE"), item("SAFE", "SUSPICIOUS", "te", source="rules"), item("SAFE", "SAFE", "te"),
        item("SUSPICIOUS", "SUSPICIOUS"),
    ]
    m = compute_metrics(items, "claude")
    assert m["scam_recall"] == pytest.approx(3 / 4)
    assert m["scam_recall_strict"] == pytest.approx(2 / 4)
    assert m["fpr_safe"] == pytest.approx(1 / 3)
    # should-warn task: positives = 4 SCAM + 1 SUSPICIOUS, TP = 4, FP = 1
    assert m["precision"] == pytest.approx(4 / 5)
    assert m["recall_warn"] == pytest.approx(4 / 5)
    assert m["f1"] == pytest.approx(0.8)
    assert m["accuracy"] == pytest.approx(5 / 8)
    assert m["per_language"]["te"] == {"n": 2, "accuracy": 0.5}
    assert m["confusion"]["SCAM"] == {"SCAM": 2, "SUSPICIOUS": 1, "SAFE": 1}
    assert m["tokens_per_1k"] == {"input": 1_000_000, "output": 100_000}
    assert m["cost_per_1k_usd"] == pytest.approx(1.0)
    assert m["fallback_rate"] == pytest.approx(1 / 8)


def test_metrics_cost_unknown_and_rules_only():
    m = compute_metrics([item("SAFE", "SAFE", cost=None)], "none")
    assert m["cost_per_1k_usd"] is None and m["fallback_rate"] is None


def test_percentile_nearest_rank():
    values = list(range(1, 101))
    assert percentile(values, 95) == 95 and percentile(values, 50) == 50 and percentile([], 95) is None


def test_prices_file(tmp_path):
    prices = load_prices(ROOT / "eval" / "prices.toml")
    assert price_for(prices, "claude", "claude-sonnet-5-5") == {"input": 2.0, "output": 10.0}
    assert price_for(prices, "ollama", "anything") == {"input": 0.0, "output": 0.0}
    assert price_for(prices, "openai", "unknown") is None
    assert price_for({}, "none", None) == {"input": 0.0, "output": 0.0}
    assert cost_usd({"input": 2.0, "output": 10.0}, 1_000_000, 100_000) == pytest.approx(3.0)
    assert load_prices(tmp_path / "missing.toml") == {}


# ---------- end-to-end ----------

def test_rules_only_run_writes_json_and_markdown(tmp_path):
    rows = run_eval.load_dataset(DATASET)
    result = asyncio.run(run_eval.run_eval(rows, None, "none", None, None, {}, "dataset.jsonl"))
    m = result["metrics"]
    assert m["n"] == len(rows) and m["cost_per_1k_usd"] == 0
    assert m["scam_recall"] >= 0.9 and m["fpr_safe"] <= 0.1  # the rules alone should already do this well
    json_path, md_path = run_eval.write_results(result, tmp_path)
    assert json_path.name == f"none_{result['date']}.json"
    saved = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(saved["items"]) == len(rows) and {"pred", "label", "total_ms", "cost_usd"} <= set(saved["items"][0])
    md = md_path.read_text(encoding="utf-8")
    assert "Scam recall" in md and "| te |" in md and "Confusion matrix" in md


def test_render_markdown_notes_missing_price():
    result = {"provider": "openai", "model": "x", "date": "2026-12-22", "dataset": "d", "links": "offline",
              "metrics": compute_metrics([item("SAFE", "SAFE", cost=None)], "openai"), "items": []}
    assert "No price" in render_markdown(result)


def fake_result(path, provider, model, f1_items, cost):
    items = [item(lbl, pred, cost=cost) for lbl, pred in f1_items]
    result = {"provider": provider, "model": model, "date": "2026-12-22", "dataset": "dataset.jsonl",
              "links": "offline", "metrics": compute_metrics(items, provider), "items": items}
    path.write_text(json.dumps(result), encoding="utf-8")
    return path


def test_compare_writes_table_and_chart(tmp_path):
    good = [("SCAM", "SCAM"), ("SAFE", "SAFE")]
    meh = [("SCAM", "SCAM"), ("SAFE", "SCAM")]
    fake_result(tmp_path / "claude_2026-12-22.json", "claude", "claude-sonnet-5-5", good, 0.002)
    fake_result(tmp_path / "ollama_2026-12-22.json", "ollama", "local", meh, 0.0)
    fake_result(tmp_path / "openai_2026-12-22.json", "openai", "x", good, None)
    assert compare.main(["--results-dir", str(tmp_path)]) == 0
    md = (tmp_path / "comparison.md").read_text(encoding="utf-8")
    lines = [l for l in md.splitlines() if l.startswith("| claude") or l.startswith("| ollama")]
    assert lines[0].startswith("| claude")  # sorted by F1
    assert "Not on the chart" in md and "openai / x" in md
    png = (tmp_path / "f1_vs_cost.png").read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) > 5000


def test_compare_picks_newest_per_model(tmp_path):
    fake_result(tmp_path / "a.json", "claude", "m", [("SAFE", "SAFE")], 0.0)
    newer = tmp_path / "b.json"
    data = json.loads(fake_result(newer, "claude", "m", [("SAFE", "SAFE")], 0.0).read_text())
    data["date"] = "2027-01-01"
    newer.write_text(json.dumps(data))
    assert compare.latest_per_model(tmp_path) == [newer]
