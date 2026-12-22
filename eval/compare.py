# compare.py: merges several eval result files into one markdown table and a PNG chart of F1 versus cost.
#   python -m eval.compare                          # newest result per provider+model in eval/results/
#   python -m eval.compare eval/results/claude_2026-12-22.json eval/results/ollama_2026-12-22.json
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval.metrics import fmt_ms, fmt_num, fmt_pct, fmt_usd  # noqa: E402

EVAL_DIR = Path(__file__).resolve().parent

# Chart styling: one series, so one hue; ink and grid stay neutral.
SERIES = "#2a78d6"
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_MUTED = "#52514e"
GRID = "#e4e3df"


def load_results(paths: list[Path]) -> list[dict]:
    results = []
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        data["_file"] = p.name
        results.append(data)
    return results


def latest_per_model(results_dir: Path) -> list[Path]:
    """Newest result file for each provider+model pair."""
    newest: dict[tuple, tuple[str, Path]] = {}
    for p in sorted(results_dir.glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            key, stamp = (d["provider"], d.get("model")), d["date"]
        except (ValueError, KeyError):
            continue
        if key not in newest or stamp >= newest[key][0]:
            newest[key] = (stamp, p)
    return [p for _, p in newest.values()]


def label_of(r: dict) -> str:
    return f"{r['provider']} / {r['model']}" if r.get("model") else f"{r['provider']} (rules only)"


def render_table(results: list[dict]) -> str:
    rows = sorted(results, key=lambda r: (r["metrics"]["f1"] is None, -(r["metrics"]["f1"] or 0)))
    lines = [
        "# Provider comparison",
        "",
        "Sorted by F1. Scam recall and FPR count SUSPICIOUS as a warning; see eval/metrics.py for definitions.",
        "",
        "| Provider / model | Date | n | Scam recall | FPR on SAFE | Precision | F1 | Accuracy | en | hi | te "
        "| Latency median | Latency p95 | Tokens / 1k (in / out) | Cost / 1k | Fallback |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        m = r["metrics"]
        lang = {k: fmt_pct(v["accuracy"]) for k, v in m["per_language"].items()}
        lines.append(
            f"| {label_of(r)} | {r['date']} | {m['n']} | {fmt_pct(m['scam_recall'])} | {fmt_pct(m['fpr_safe'])} "
            f"| {fmt_pct(m['precision'])} | {fmt_num(m['f1'])} | {fmt_pct(m['accuracy'])} "
            f"| {lang.get('en', 'n/a')} | {lang.get('hi', 'n/a')} | {lang.get('te', 'n/a')} "
            f"| {fmt_ms(m['latency_ms']['median'])} | {fmt_ms(m['latency_ms']['p95'])} "
            f"| {m['tokens_per_1k']['input']:,.0f} / {m['tokens_per_1k']['output']:,.0f} "
            f"| {fmt_usd(m['cost_per_1k_usd'])} | {fmt_pct(m['fallback_rate'])} |"
        )
    datasets = {r["dataset"] for r in results}
    if len(datasets) > 1:
        lines += ["", f"_Warning: these runs used different datasets ({', '.join(sorted(datasets))}); "
                      "scores are not directly comparable._"]
    no_cost = [label_of(r) for r in results if r["metrics"]["cost_per_1k_usd"] is None]
    if no_cost:
        lines += ["", f"_Not on the chart (no price in eval/prices.toml): {', '.join(no_cost)}._"]
    return "\n".join(lines) + "\n"


def render_chart(results: list[dict], out: Path) -> Path:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    points = [(r["metrics"]["cost_per_1k_usd"], r["metrics"]["f1"], label_of(r)) for r in results
              if r["metrics"]["cost_per_1k_usd"] is not None and r["metrics"]["f1"] is not None]
    fig, ax = plt.subplots(figsize=(8, 5), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    if points:
        xs, ys, labels = zip(*points)
        ax.scatter(xs, ys, s=90, color=SERIES, edgecolors=SURFACE, linewidths=2, zorder=3)
        for x, y, label in points:
            ax.annotate(label, (x, y), xytext=(8, 6), textcoords="offset points", fontsize=9, color=INK)
        right = max(xs) * 1.35 if max(xs) > 0 else 1
        ax.set_xlim(left=-0.03 * right, right=right)  # small margin so $0 points (local models) aren't clipped
    else:
        ax.text(0.5, 0.5, "No runs with both F1 and a price", ha="center", va="center",
                transform=ax.transAxes, color=INK_MUTED)
        ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.05)
    ax.set_title("F1 versus cost per 1,000 checks", loc="left", fontsize=12, color=INK, pad=12)
    ax.set_xlabel("Cost per 1,000 checks (USD)", color=INK_MUTED)
    ax.set_ylabel("F1 (should warn)", color=INK_MUTED)
    ax.grid(True, color=GRID, linewidth=0.8, zorder=0)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_MUTED, labelsize=9)
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, facecolor=SURFACE)
    plt.close(fig)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare eval results across providers.")
    ap.add_argument("files", nargs="*", type=Path, help="result JSON files (default: newest per provider+model)")
    ap.add_argument("--results-dir", type=Path, default=EVAL_DIR / "results")
    ap.add_argument("--out-md", type=Path, help="default: <results-dir>/comparison.md")
    ap.add_argument("--out-png", type=Path, help="default: <results-dir>/f1_vs_cost.png")
    args = ap.parse_args(argv)
    files = args.files or latest_per_model(args.results_dir)
    if not files:
        raise SystemExit(f"No result files found in {args.results_dir}. Run `python -m eval.run_eval` first.")
    results = load_results(files)
    md_path = args.out_md or args.results_dir / "comparison.md"
    png_path = args.out_png or args.results_dir / "f1_vs_cost.png"
    table = render_table(results)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(table + f"\n![F1 versus cost]({png_path.name})\n", encoding="utf-8")
    render_chart(results, png_path)
    print(table)
    print(f"Wrote {md_path} and {png_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
