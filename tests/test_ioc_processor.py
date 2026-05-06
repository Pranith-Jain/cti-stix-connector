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
