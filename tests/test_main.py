import json
from pathlib import Path

from src.main import run


def test_run_produces_outputs(tmp_path: Path):
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "output"
    data_dir.mkdir()
    out_dir.mkdir()
    (data_dir / "threat_data.json").write_text(json.dumps({
        "campaign_name": "Operation ShadowByte",
        "date": "2024-01-15",
        "description": "test",
        "intrusion_set": {"name": "APT-Test", "aliases": [], "motivation": "Financial gain"},
        "iocs": [{"value": "192.168.1.100", "context": "C2 server"}],
        "ttps": [{"technique": "T1566.001", "name": "Spear-phishing Attachment"}],
    }))
    (data_dir / "ioc_feed.csv").write_text(
        "indicator,confidence,tags\n203.0.113.45,high,malware;c2\n"
    )
    cfg = tmp_path / "config.yml"
    cfg.write_text(f"""
input:
  threat_data: "{data_dir / 'threat_data.json'}"
  ioc_feed: "{data_dir / 'ioc_feed.csv'}"
output:
  enriched_iocs: "{out_dir / 'enriched_iocs.json'}"
  stix_bundle: "{out_dir / 'threat_bundle.json'}"
processing:
  min_confidence: 0
  enable_enrichment: true
""")
    rc = run(["--config", str(cfg), "--log-level", "WARNING"])
    assert rc == 0
    enriched = json.loads((out_dir / "enriched_iocs.json").read_text())
    bundle = json.loads((out_dir / "threat_bundle.json").read_text())
    assert len(enriched["iocs"]) == 2
    assert bundle["type"] == "bundle"
