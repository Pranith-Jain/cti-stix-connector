import argparse
import json
import logging
import sys
from pathlib import Path

from src.ioc_processor import IOCProcessor
from src.sources.mti import SUPPORTED_SOURCES as MTI_SUPPORTED, fetch_mti
from src.stix_generator import STIXGenerator
from src.utils import load_config, read_csv_iocs, read_json, setup_logging


log = logging.getLogger("cti")


def _merge_sources(
    threat_data: dict, csv_rows: list[dict], mti_rows: list[dict] | None = None
) -> list[dict]:
    iocs = list(threat_data.get("iocs", []))
    for row in csv_rows:
        iocs.append({
            "value": row["indicator"],
            "confidence": row.get("confidence", ""),
            "tags": row.get("tags", []),
            "context": "",
        })
    if mti_rows:
        iocs.extend(mti_rows)
    return iocs


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CTI STIX Connector")
    parser.add_argument("--config", default="config.yml", help="Path to config.yml")
    parser.add_argument("--log-level", default="INFO", help="Logging level (DEBUG/INFO/WARNING/ERROR)")
    args = parser.parse_args(argv)

    setup_logging(args.log_level)

    try:
        config = load_config(args.config)
        log.info("Loaded config from %s", args.config)

        threat_data = read_json(config["input"]["threat_data"])
        csv_rows = read_csv_iocs(config["input"]["ioc_feed"])
        log.info("Loaded %d IOCs from threat_data + %d from CSV",
                 len(threat_data.get("iocs", [])), len(csv_rows))

        # Optional remote MTI source — driven by config.sources.mti.
        mti_cfg = (config.get("sources") or {}).get("mti") or {}
        mti_rows: list[dict] = []
        if mti_cfg.get("enabled"):
            mti_sources = mti_cfg.get("views") or list(MTI_SUPPORTED)
            mti_rows = fetch_mti(
                sources=mti_sources,
                base_url=mti_cfg.get("base_url", "https://mythreatintel.com/api/v1"),
                per_source_limit=int(mti_cfg.get("per_source_limit", 200)),
                timeout=float(mti_cfg.get("timeout_s", 15)),
                on_source_error=mti_cfg.get("on_error", "skip"),
            )
            log.info("Loaded %d normalized rows from MTI", len(mti_rows))

        merged = _merge_sources(threat_data, csv_rows, mti_rows)

        proc = IOCProcessor(config)
        enriched = proc.process_all(merged)
        log.info("Enriched %d IOCs (after filter)", len(enriched))

        out_enriched = Path(config["output"]["enriched_iocs"])
        out_enriched.parent.mkdir(parents=True, exist_ok=True)
        out_enriched.write_text(json.dumps({"iocs": enriched}, indent=2))
        log.info("Wrote %s", out_enriched)

        gen = STIXGenerator(config)
        bundle = gen.generate_bundle(threat_data, enriched)

        out_bundle = Path(config["output"]["stix_bundle"])
        out_bundle.parent.mkdir(parents=True, exist_ok=True)
        out_bundle.write_text(bundle.serialize(indent=2))
        log.info("Wrote %s (%d STIX objects)", out_bundle, len(bundle.objects))

        return 0
    except FileNotFoundError as e:
        log.error("Input file not found: %s", e)
        return 2
    except Exception as e:  # noqa: BLE001
        log.exception("Pipeline failed: %s", e)
        return 1


if __name__ == "__main__":
    sys.exit(run())
