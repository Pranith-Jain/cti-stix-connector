import textwrap
from pathlib import Path

import json
import logging

from src.utils import defang, is_defanged, load_config, read_csv_iocs, read_json, setup_logging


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


def test_read_json_parses_threat_data(tmp_path: Path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"campaign_name": "Op", "iocs": []}))
    assert read_json(str(p))["campaign_name"] == "Op"


def test_read_csv_iocs_returns_list_of_dicts(tmp_path: Path):
    p = tmp_path / "f.csv"
    p.write_text("indicator,confidence,tags\n1.2.3.4,high,malware;c2\nbad.ru,medium,phishing\n")
    rows = read_csv_iocs(str(p))
    assert rows == [
        {"indicator": "1.2.3.4", "confidence": "high", "tags": ["malware", "c2"]},
        {"indicator": "bad.ru", "confidence": "medium", "tags": ["phishing"]},
    ]


def test_setup_logging_sets_root_level():
    setup_logging("DEBUG")
    assert logging.getLogger().level == logging.DEBUG
