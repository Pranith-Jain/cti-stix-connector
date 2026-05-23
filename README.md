# CTI STIX Connector

A containerized Python CLI that ingests threat intel from a JSON campaign file,
a CSV IOC feed, and (optionally) the [MyThreatIntel](https://mythreatintel.com)
API, classifies and enriches the IOCs, and emits a valid STIX 2.1 bundle.

## Quick start

```bash
# Build and run the container (single line — paste safe)
docker build -t cti-connector:1.0 . && docker run --rm -v "$(pwd)/data":/data:ro -v "$(pwd)/output":/output cti-connector:1.0

# Validate the STIX bundle (snippet from the spec's "Testing Your Work")
python -c "import json; from stix2 import parse; b=parse(open('output/threat_bundle.json').read()); print(f'Valid STIX bundle with {len(b.objects)} objects')"
```

Expected: `[SUCCESS] Processing completed successfully` and
`Valid STIX bundle with 23 objects`.

## Project structure

```
homework/
├── src/
│   ├── main.py                    # CLI orchestrator
│   ├── ioc_processor.py           # IOCProcessor: classify + enrich + filter
│   ├── stix_generator.py          # STIXGenerator: build STIX 2.1 Bundle
│   ├── utils.py                   # config / JSON / CSV / defang / logging
│   └── sources/
│       └── mti.py                 # Optional MyThreatIntel API source
├── tests/                         # 38 unit tests (pytest)
├── data/                          # input volume (mounted ro at /data)
│   ├── threat_data.json
│   └── ioc_feed.csv
├── output/                        # output volume (mounted rw at /output)
│   ├── enriched_iocs.json         # sample (from a real run)
│   └── threat_bundle.json         # sample (valid STIX 2.1, 23 objects)
├── Dockerfile                     # python:3.11-slim, non-root ctiuser UID 1000
├── entrypoint.sh                  # bash strict-mode + input validation
├── requirements.txt               # runtime deps (pinned)
├── requirements-dev.txt           # adds pytest
├── config.yml                     # container paths (/data, /output)
├── config.local.yml               # local paths (for non-Docker runs)
├── .dockerignore
├── .gitignore
└── README.md
```

## Installation

### Build the Docker image

```bash
docker build -t cti-connector:1.0 .
```

### Run locally (without Docker)

```bash
python3.11 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m src.main --config config.local.yml --log-level INFO
```

## MyThreatIntel source (optional)

When you want the connector to pull live intel from
[mythreatintel.com](https://mythreatintel.com) in addition to the file
inputs, enable the `sources.mti` block in `config.yml`:

```yaml
sources:
  mti:
    enabled: true
    views: ["leaks", "cve", "groups"]   # subset is fine
    per_source_limit: 200
    timeout_s: 15
    on_error: skip                       # "skip" or "raise"
```

…and pass an API key into the container:

```bash
docker run --rm \
  -e MTI_API_KEY="$MTI_API_KEY" \
  -v "$(pwd)/data":/data:ro \
  -v "$(pwd)/output":/output \
  cti-connector:1.0
```

Behaviour:

- `enabled: false` (default) — the MTI step is skipped entirely; pipeline runs file-only.
- `enabled: true` + no `MTI_API_KEY` — logs a warning, skips MTI, runs file-only.
- `enabled: true` + valid key — fetches each enabled view, normalizes each row into the connector's IoC shape, and appends to the merged input. Failed views log + continue when `on_error: skip`; raise when `on_error: raise`.
- All three views (`leaks`, `cve`, `groups`) are flattened into the same `{value, type, confidence, tags, context}` shape the rest of the pipeline already consumes. The `IOCProcessor` filter drops rows that can't be classified.

The fetcher lives at `src/sources/mti.py`. Add new MTI views by adding a normalizer entry to `_NORMALIZERS`.

## Usage

```bash
# Build
docker build -t cti-connector:1.0 .
```

Single-line run (recommended — avoids backslash issues on copy-paste):

```bash
docker run --rm -v "$(pwd)/data":/data:ro -v "$(pwd)/output":/output cti-connector:1.0
```

Multi-line equivalent (each `\` must be the very last character on its line — no trailing space):

```bash
docker run --rm \
  -v "$(pwd)/data":/data:ro \
  -v "$(pwd)/output":/output \
  cti-connector:1.0
```

Outputs:
- `output/enriched_iocs.json` — IOCs with detected type, normalized confidence,
  computed `risk_score`, and merged tags.
- `output/threat_bundle.json` — STIX 2.1 Bundle (intrusion-set, campaign,
  attack-patterns, indicators, relationships).

### Validate the STIX bundle (from the spec)

```python
import json
from stix2 import parse

with open('output/threat_bundle.json') as f:
    bundle = parse(f.read())
print(f"Valid STIX bundle with {len(bundle.objects)} objects")
```

Expected output: `Valid STIX bundle with 23 objects`.

### Tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

38 tests covering classification (incl. defanged inputs), enrichment, risk
scoring, STIX object shape, and an end-to-end smoke test of `main.run()`.

## Configuration (`config.yml`)

| Key | Meaning |
|---|---|
| `input.threat_data` | Path to the campaign JSON (mounted at `/data/threat_data.json`) |
| `input.ioc_feed` | Path to the CSV IOC feed (mounted at `/data/ioc_feed.csv`) |
| `output.enriched_iocs` | Where to write enriched IOC JSON |
| `output.stix_bundle` | Where to write the STIX bundle |
| `processing.min_confidence` | Drop IOCs whose normalized confidence is below this (0–100) |
| `processing.enable_enrichment` | If false, skip risk-score computation |

## Technical decisions

### IOC classification

Regex-based, applied **after** defanging (`hxxp[s]?://` → `http[s]?://`,
`[.]` → `.`):
- `ipv4` — strict 0–255 octet check
- `url` — starts with `http://` or `https://`
- `email` — `local@domain.tld`
- `hash` — hex of length 32 (MD5), 40 (SHA-1), 64 (SHA-256)
- `domain` — RFC-ish hostname (last so it doesn't shadow URL/email)
- `unknown` — none of the above (filtered out by `process_all`)

### Risk scoring (0–100, clamped)

```
risk_score = type_base + round(confidence * 0.3) + context_boost
```
- `type_base`: ipv4=40, domain=50, url=60, hash=70, email=45.
- `confidence` is normalized: `high=85`, `medium=50`, `low=20`, numerics
  pass through, missing → 50.
- `context_boost`: +15 per matched keyword (`c2`, `malware`, `trojan`,
  `phishing`, `ransomware`, `exploit`) in `context` or `tags`, capped at +30.

### Code structure

Three single-responsibility modules:
- `src/utils.py` — pure helpers (config loader, JSON/CSV readers, defang,
  logging). No business logic.
- `src/ioc_processor.py` — `IOCProcessor` class. Knows nothing about STIX.
- `src/stix_generator.py` — `STIXGenerator` class. Consumes already-enriched
  IOCs plus raw campaign metadata. Knows nothing about CSV/YAML.
- `src/main.py` — the only place that knows about file paths and CLI.

This makes each module easy to test in isolation and easy to swap (e.g.,
replace the CSV reader with a Kafka consumer without touching scoring or STIX
code).

## Limitations & improvements

- Hash detection is by length only; collisions with arbitrary hex strings
  are possible. A future version could verify via known-malware feeds.
- Risk scoring is deterministic but not learned. A real connector would
  enrich against a TIP (VirusTotal, OTX) and weight by reputation.
- No deduplication across sources — duplicate IOCs become duplicate STIX
  Indicators.
- No retry / backoff for I/O failures; suitable for batch usage only.
- Test coverage is on the unit level; an end-to-end Docker test (e.g.
  `testcontainers`) would catch entrypoint regressions.

## OpenCTI connector concept

To turn this into an OpenCTI connector you would add:
- `pycti` (the OpenCTI Python client) and a connector worker loop using
  `OpenCTIConnectorHelper` (consume `EXTERNAL_IMPORT` or
  `INTERNAL_ENRICHMENT` events).
- Configuration via env vars (`OPENCTI_URL`, `OPENCTI_TOKEN`,
  `CONNECTOR_ID`, `CONNECTOR_TYPE`, `CONNECTOR_SCOPE`).
- A scheduler (cron-like `interval`) that pulls the feed and pushes the
  generated STIX bundle via `helper.send_stix2_bundle(...)`.
- Logging routed through `helper.log_info/error` so it appears in the
  OpenCTI UI.
- A `docker-compose.yml` snippet alongside the OpenCTI stack.
- Object identity: stable IDs (`identity` for the data source, deterministic
  UUIDv5 for indicators) so re-imports don't create duplicates.
