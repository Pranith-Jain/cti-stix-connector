import textwrap
from pathlib import Path

from src.utils import load_config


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
