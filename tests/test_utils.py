import textwrap
from pathlib import Path

from src.utils import defang, is_defanged, load_config


def test_load_config_returns_nested_dict(tmp_path: Path):
    cfg = tmp_path / "config.yml"
    cfg.write_text(textwrap.dedent("""
        input:
          threat_data: "/data/threat_data.json"
          ioc_feed: "/data/ioc_feed.csv"
        output:
          enriched_iocs: "/output/enriched_iocs.json"
          stix_bundle: "/output/threat_bundle.json"
        processing:
          min_confidence: 50
          enable_enrichment: true
    """))
    result = load_config(str(cfg))
    assert result["input"]["threat_data"] == "/data/threat_data.json"
    assert result["processing"]["min_confidence"] == 50
    assert result["processing"]["enable_enrichment"] is True


def test_defang_strips_brackets_around_dot():
    assert defang("evil[.]com") == "evil.com"


def test_defang_replaces_hxxp_scheme():
    assert defang("hxxp://evil[.]com/payload") == "http://evil.com/payload"
    assert defang("hxxps://evil[.]com") == "https://evil.com"


def test_defang_idempotent_on_clean_input():
    assert defang("http://evil.com") == "http://evil.com"


def test_is_defanged_detects_markers():
    assert is_defanged("evil[.]com") is True
    assert is_defanged("hxxp://x.y") is True
    assert is_defanged("http://x.y") is False
