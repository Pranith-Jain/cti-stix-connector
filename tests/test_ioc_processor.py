import pytest

from src.ioc_processor import IOCProcessor


@pytest.fixture
def proc():
    return IOCProcessor(config={"processing": {"min_confidence": 0, "enable_enrichment": True}})


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.100", "ipv4"),
    ("203.0.113.45", "ipv4"),
    ("malicious-domain.com", "domain"),
    ("badsite.ru", "domain"),
    ("http://evil.com/payload", "url"),
    ("https://x.y/z", "url"),
    ("5d41402abc4b2a76b9719d911017c592", "hash"),                       # MD5
    ("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", "hash"),               # SHA1
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash"),  # SHA256
    ("attacker@evil.com", "email"),
])
def test_classify_known_types(proc, value, expected):
    assert proc.classify_ioc(value) == expected


def test_classify_handles_defanged_url(proc):
    assert proc.classify_ioc("hxxp://evil[.]com/payload") == "url"


def test_classify_handles_defanged_domain(proc):
    assert proc.classify_ioc("evil[.]com") == "domain"


def test_classify_unknown_returns_unknown(proc):
    assert proc.classify_ioc("not an indicator !!") == "unknown"


def test_enrich_assigns_type_and_default_confidence(proc):
    out = proc.enrich_ioc({"value": "192.168.1.100", "context": "C2 server"})
    assert out["type"] == "ipv4"
    assert out["confidence"] == 50  # default mid
    assert "risk_score" in out
    assert 0 <= out["risk_score"] <= 100


def test_enrich_normalizes_string_confidence(proc):
    out = proc.enrich_ioc({"value": "203.0.113.45", "confidence": "high", "tags": ["malware", "c2"]})
    assert out["confidence"] == 85
    assert out["type"] == "ipv4"


def test_risk_score_higher_for_high_confidence_c2(proc):
    low = proc.enrich_ioc({"value": "1.1.1.1", "confidence": "low", "context": ""})
    high = proc.enrich_ioc({"value": "2.2.2.2", "confidence": "high", "context": "c2"})
    assert high["risk_score"] > low["risk_score"]


def test_enrich_handles_defanged_input(proc):
    out = proc.enrich_ioc({"value": "hxxp://evil[.]com/payload", "context": "Malware URL"})
    assert out["type"] == "url"
    assert out["value"] == "http://evil.com/payload"


def test_enrich_preserves_and_merges_tags(proc):
    out = proc.enrich_ioc({"value": "bad.ru", "tags": ["phishing"], "context": "Phishing"})
    assert "phishing" in out["tags"]


def test_process_all_merges_and_enriches():
    p = IOCProcessor({"processing": {"min_confidence": 0, "enable_enrichment": True}})
    iocs = [
        {"value": "192.168.1.100", "context": "C2 server"},
        {"value": "5d41402abc4b2a76b9719d911017c592", "context": "Malware hash"},
        {"value": "203.0.113.45", "confidence": "high", "tags": ["malware", "c2"]},
    ]
    out = p.process_all(iocs)
    assert len(out) == 3
    types = {o["type"] for o in out}
    assert types == {"ipv4", "hash"}


def test_process_all_filters_below_min_confidence():
    p = IOCProcessor({"processing": {"min_confidence": 60, "enable_enrichment": True}})
    iocs = [
        {"value": "1.1.1.1", "confidence": "low"},      # confidence=20, dropped
        {"value": "2.2.2.2", "confidence": "high"},     # confidence=85, kept
    ]
    out = p.process_all(iocs)
    assert [o["value"] for o in out] == ["2.2.2.2"]


def test_process_all_drops_unknown_types():
    p = IOCProcessor({"processing": {"min_confidence": 0, "enable_enrichment": True}})
    out = p.process_all([{"value": "garbage !!!"}, {"value": "1.1.1.1"}])
    assert [o["value"] for o in out] == ["1.1.1.1"]
