import re

from src.utils import defang


_RE_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$")
_RE_URL = re.compile(r"^https?://", re.IGNORECASE)
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_RE_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")
_RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")


class IOCProcessor:
    def __init__(self, config: dict):
        self.config = config or {}
        proc_cfg = self.config.get("processing", {})
        self.min_confidence = int(proc_cfg.get("min_confidence", 0))
        self.enrichment_enabled = bool(proc_cfg.get("enable_enrichment", True))

    def classify_ioc(self, indicator: str) -> str:
        value = defang(indicator).strip()
        if _RE_IPV4.match(value):
            return "ipv4"
        if _RE_URL.match(value):
            return "url"
        if _RE_EMAIL.match(value):
            return "email"
        if _RE_MD5.match(value) or _RE_SHA1.match(value) or _RE_SHA256.match(value):
            return "hash"
        if _RE_DOMAIN.match(value):
            return "domain"
        return "unknown"
