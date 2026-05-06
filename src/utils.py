import csv
import json
import logging
import re

import yaml


_DEFANG_DOT = re.compile(r"\[\.\]")
_DEFANG_HXXP = re.compile(r"^hxxp(s?)://", re.IGNORECASE)


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def defang(value: str) -> str:
    """Reverse common defanging: hxxp -> http, [.] -> ."""
    refanged = _DEFANG_HXXP.sub(r"http\1://", value)
    return _DEFANG_DOT.sub(".", refanged)


def is_defanged(value: str) -> bool:
    return bool(_DEFANG_DOT.search(value) or _DEFANG_HXXP.match(value))


def read_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def read_csv_iocs(path: str) -> list[dict]:
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            tags = [t.strip() for t in row.get("tags", "").split(";") if t.strip()]
            rows.append({
                "indicator": row["indicator"].strip(),
                "confidence": row.get("confidence", "").strip().lower(),
                "tags": tags,
            })
    return rows


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        force=True,
    )
