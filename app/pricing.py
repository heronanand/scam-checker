# pricing.py: token prices (USD per 1M tokens) from a TOML file, shared by /stats and the eval scripts.
from __future__ import annotations

import tomllib
from pathlib import Path

DEFAULT_PRICES_PATH = Path(__file__).resolve().parents[1] / "eval" / "prices.toml"


def load_prices(path: Path | str = DEFAULT_PRICES_PATH) -> dict:
    path = Path(path)
    if not path.exists():
        return {}
    with path.open("rb") as f:
        return tomllib.load(f)


def price_for(prices: dict, provider: str | None, model: str | None) -> dict | None:
    """{"input": usd_per_1M, "output": usd_per_1M} or None if not configured. "*" matches any model."""
    if provider in (None, "none"):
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
