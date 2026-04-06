import json
from pathlib import Path

from config import OUTPUT_PATH


def generate_report(report: dict) -> str:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
    return str(Path(OUTPUT_PATH).resolve())
