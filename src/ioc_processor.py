import re

from src.utils import defang


_RE_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$")
_RE_URL = re.compile(r"^https?://", re.IGNORECASE)
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_RE_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")
_RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")

_TYPE_BASE = {"ipv4": 40, "domain": 50, "url": 60, "hash": 70, "email": 45, "unknown": 20}
_CONFIDENCE_STR = {"high": 85, "medium": 50, "low": 20}
_CONTEXT_KEYWORDS = ("c2", "malware", "trojan", "phishing", "ransomware", "exploit")


def _normalize_confidence(value) -> int:
    if value is None or value == "":
        return 50
    if isinstance(value, (int, float)):
        return max(0, min(100, int(value)))
    key = str(value).strip().lower()
    return _CONFIDENCE_STR.get(key, 50)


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

    def enrich_ioc(self, ioc_data: dict) -> dict:
        raw_value = str(ioc_data.get("value", "")).strip()
        clean_value = defang(raw_value)
        ioc_type = self.classify_ioc(clean_value)
        confidence = _normalize_confidence(ioc_data.get("confidence"))

        context = str(ioc_data.get("context", "")).lower()
        tags = list(ioc_data.get("tags", []))
        haystack = f"{context} {' '.join(tags)}".lower()

        boost = sum(15 for kw in _CONTEXT_KEYWORDS if kw in haystack)
        boost = min(boost, 30)

        if self.enrichment_enabled:
            confidence_component = round(confidence * 0.3)
            risk_score = _TYPE_BASE.get(ioc_type, 20) + confidence_component + boost
        else:
            risk_score = _TYPE_BASE.get(ioc_type, 20)
        risk_score = max(0, min(100, risk_score))

        return {
            "value": clean_value,
            "type": ioc_type,
            "context": ioc_data.get("context", ""),
            "confidence": confidence,
            "risk_score": risk_score,
            "tags": tags,
        }

    def process_all(self, iocs: list[dict]) -> list[dict]:
        enriched = []
        for ioc in iocs:
            item = self.enrich_ioc(ioc)
            if item["type"] == "unknown":
                continue
            if item["confidence"] < self.min_confidence:
                continue
            enriched.append(item)
        return enriched
