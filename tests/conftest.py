# conftest.py: shared pytest helpers, mainly loading the sample scam / genuine messages.
import json
from pathlib import Path

SAMPLES = Path(__file__).parent / "samples"


def load_samples(name: str) -> list[dict]:
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


SCAMS = load_samples("scams.json")
GENUINE = load_samples("genuine.json")
