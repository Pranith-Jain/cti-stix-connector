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
