# CTI STIX Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a containerized Python application that ingests threat intel from a JSON campaign file and a CSV IOC feed, classifies and enriches IOCs (with risk scores), and emits a valid STIX 2.1 bundle.

**Architecture:** Three-module Python pipeline (`ioc_processor` → `stix_generator` → `main` orchestrator) packaged in a `python:3.11-slim` Docker image with a non-root user, bind-mounted `/data` (input) and `/output` (output) volumes, and a bash entrypoint that validates inputs before exec'ing the app. Tests use `pytest` and exercise classification, enrichment, and STIX shape per module.

**Tech Stack:** Python 3.11, `stix2==3.0.1`, `pyyaml==6.0.1`, `pandas==2.1.4`, `python-dateutil==2.8.2`, `pytest` (dev), Docker, bash.

---

## File Structure

```
homework/
├── src/
│   ├── __init__.py
│   ├── main.py                 # CLI entry: orchestrates pipeline
│   ├── ioc_processor.py        # IOCProcessor: classify + enrich + merge sources
│   ├── stix_generator.py       # STIXGenerator: build STIX 2.1 Bundle
│   └── utils.py                # config loader, JSON/CSV readers, logging setup, defang helpers
├── tests/
│   ├── __init__.py
│   ├── test_ioc_processor.py   # classification (incl. defanged), enrichment, scoring, filtering
│   ├── test_stix_generator.py  # object creation, pattern shape, bundle composition
│   └── test_utils.py           # defang, config load, file I/O
├── data/                       # input volume (mounted ro at /data)
│   ├── threat_data.json
│   └── ioc_feed.csv
├── output/                     # output volume (mounted rw at /output)
│   ├── enriched_iocs.json      # generated
│   └── threat_bundle.json      # generated
├── docs/
│   └── superpowers/plans/2026-05-06-cti-stix-connector.md   # THIS FILE
├── Dockerfile
├── entrypoint.sh
├── requirements.txt
├── requirements-dev.txt        # pytest only
├── config.yml
├── .dockerignore
├── .gitignore
└── README.md
```

**Responsibility split:**
- `utils.py` — pure helpers (no side effects beyond logging): `load_config(path)`, `read_json(path)`, `read_csv_iocs(path)`, `setup_logging(level)`, `defang(value)` / `is_defanged(value)`.
- `ioc_processor.py` — `IOCProcessor` class only. Knows nothing about STIX.
- `stix_generator.py` — `STIXGenerator` class only. Consumes already-enriched IOCs (dicts) plus the raw `threat_data` campaign metadata. Knows nothing about CSV/YAML.
- `main.py` — wires them together. Argparse, error handling, exit codes.

**Existing files at repo root** (`threat_data.json`, `ioc_feed.csv`, `config.yml`, `exercice.html`) — Task 1 moves the three input files into `data/`; `config.yml` stays at root and `exercice.html` stays as the spec.

---

## Task 1: Project Skeleton

**Files:**
- Create: `src/__init__.py`, `tests/__init__.py`, `requirements.txt`, `requirements-dev.txt`, `.gitignore`, `.dockerignore`, `data/` (move existing inputs)
- Move: `threat_data.json` → `data/threat_data.json`, `ioc_feed.csv` → `data/ioc_feed.csv`

- [ ] **Step 1: Create directories and move input files**

```bash
mkdir -p src tests data output
git mv threat_data.json data/threat_data.json 2>/dev/null || mv threat_data.json data/threat_data.json
git mv ioc_feed.csv data/ioc_feed.csv 2>/dev/null || mv ioc_feed.csv data/ioc_feed.csv
touch src/__init__.py tests/__init__.py
```

- [ ] **Step 2: Write `requirements.txt`**

```
stix2==3.0.1
pyyaml==6.0.1
pandas==2.1.4
python-dateutil==2.8.2
```

- [ ] **Step 3: Write `requirements-dev.txt`**

```
-r requirements.txt
pytest==8.3.3
```

- [ ] **Step 4: Write `.gitignore`**

```
__pycache__/
*.pyc
.pytest_cache/
.venv/
venv/
output/*.json
.DS_Store
```

- [ ] **Step 5: Write `.dockerignore`**

```
__pycache__
*.pyc
.pytest_cache
.venv
venv
.git
.gitignore
tests/
docs/
exercice.html
output/*.json
README.md
```

- [ ] **Step 6: Verify layout**

Run: `ls -la src tests data && cat requirements.txt`
Expected: `src/__init__.py`, `tests/__init__.py`, `data/threat_data.json`, `data/ioc_feed.csv` all listed.

- [ ] **Step 7: Set up local venv and install dev deps**

Run: `python3.11 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt`
Expected: `pip` exits 0; `pytest --version` prints `pytest 8.3.3`.

- [ ] **Step 8: Commit**

```bash
git init 2>/dev/null || true
git add .gitignore .dockerignore requirements.txt requirements-dev.txt src/__init__.py tests/__init__.py data/
git commit -m "chore: scaffold project structure and dependencies"
```

---

## Task 2: utils — config loader

**Files:**
- Create: `src/utils.py`
- Test: `tests/test_utils.py`

- [ ] **Step 1: Write the failing test**

`tests/test_utils.py`:
```python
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_utils.py::test_load_config_returns_nested_dict -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'src.utils'` or `ImportError`.

- [ ] **Step 3: Write minimal implementation**

`src/utils.py`:
```python
import yaml


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_utils.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/utils.py tests/test_utils.py
git commit -m "feat(utils): add YAML config loader"
```

---

## Task 3: utils — defang helpers

**Files:**
- Modify: `src/utils.py`
- Modify: `tests/test_utils.py`

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_utils.py`:
```python
from src.utils import defang, is_defanged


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_utils.py -v`
Expected: 4 new tests fail with `ImportError: cannot import name 'defang'`.

- [ ] **Step 3: Implement defang helpers**

Append to `src/utils.py`:
```python
import re

_DEFANG_DOT = re.compile(r"\[\.\]")
_DEFANG_HXXP = re.compile(r"^hxxp(s?)://", re.IGNORECASE)


def defang(value: str) -> str:
    """Reverse common defanging: hxxp -> http, [.] -> ."""
    refanged = _DEFANG_HXXP.sub(r"http\1://", value)
    return _DEFANG_DOT.sub(".", refanged)


def is_defanged(value: str) -> bool:
    return bool(_DEFANG_DOT.search(value) or _DEFANG_HXXP.match(value))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_utils.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/utils.py tests/test_utils.py
git commit -m "feat(utils): add defang and is_defanged helpers"
```

---

## Task 4: utils — input file readers and logging

**Files:**
- Modify: `src/utils.py`
- Modify: `tests/test_utils.py`

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_utils.py`:
```python
import json
import logging

from src.utils import read_json, read_csv_iocs, setup_logging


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_utils.py -v`
Expected: 3 new tests fail with `ImportError`.

- [ ] **Step 3: Implement readers and logging**

Append to `src/utils.py`:
```python
import csv
import json
import logging


def read_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def read_csv_iocs(path: str) -> list[dict]:
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            tags = [t.strip() for t in row.get("tags", "").split(";") if t.strip()]
            rows.append({
                "indicator": row["indicator"].strip(),
                "confidence": row.get("confidence", "").strip().lower(),
                "tags": tags,
            })
    return rows


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        force=True,
    )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_utils.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/utils.py tests/test_utils.py
git commit -m "feat(utils): add JSON/CSV readers and logging setup"
```

---

## Task 5: IOCProcessor — classify_ioc

**Files:**
- Create: `src/ioc_processor.py`
- Test: `tests/test_ioc_processor.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_ioc_processor.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'src.ioc_processor'`.

- [ ] **Step 3: Implement classify_ioc**

`src/ioc_processor.py`:
```python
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ioc_processor.py tests/test_ioc_processor.py
git commit -m "feat(ioc_processor): classify IOCs incl. defanged values"
```

---

## Task 6: IOCProcessor — enrich_ioc and risk score

**Files:**
- Modify: `src/ioc_processor.py`
- Modify: `tests/test_ioc_processor.py`

**Risk-score model (deterministic, documented in README):**
- Type base: `ipv4=40, domain=50, url=60, hash=70, email=45, unknown=20`.
- Confidence component: `high → +30`, `medium → +15`, `low → +5`; numeric `n` (0–100) → `+round(n*0.3)`. Missing → `+15` (treated as medium).
- Context boosts (case-insensitive substring match on `context` plus tags): `+15` for any of `c2`, `malware`, `trojan`, `phishing`, `ransomware`, `exploit`. Multiple boosts stack but cap at `+30`.
- Final score clamped to `[0, 100]`.

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_ioc_processor.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: 5 new tests fail with `AttributeError: ... 'enrich_ioc'`.

- [ ] **Step 3: Implement enrich_ioc**

Append to `src/ioc_processor.py`:
```python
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


class IOCProcessor:  # noqa: F811  (extending earlier definition)
    # methods below appended in same file in real implementation; shown
    # separately here for clarity. In code, place them inside the class above.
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
```

> **Note for the engineer:** the `class IOCProcessor` block above is shown twice for readability — in the actual file, `enrich_ioc` is a method of the original class. Place the helpers (`_TYPE_BASE`, `_normalize_confidence`, etc.) at module scope above the class and `enrich_ioc` inside the class.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ioc_processor.py tests/test_ioc_processor.py
git commit -m "feat(ioc_processor): enrich IOCs with type, confidence, risk score"
```

---

## Task 7: IOCProcessor — process_all (merge sources, filter)

**Files:**
- Modify: `src/ioc_processor.py`
- Modify: `tests/test_ioc_processor.py`

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_ioc_processor.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: 3 new tests fail with `AttributeError: ... 'process_all'`.

- [ ] **Step 3: Implement process_all**

Add inside `IOCProcessor` (in `src/ioc_processor.py`):
```python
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_ioc_processor.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ioc_processor.py tests/test_ioc_processor.py
git commit -m "feat(ioc_processor): process_all with min_confidence filter"
```

---

## Task 8: STIXGenerator — IntrusionSet, Campaign, AttackPatterns

**Files:**
- Create: `src/stix_generator.py`
- Test: `tests/test_stix_generator.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_stix_generator.py`:
```python
import pytest

from src.stix_generator import STIXGenerator


@pytest.fixture
def threat_data():
    return {
        "campaign_name": "Operation ShadowByte",
        "date": "2024-01-15",
        "description": "Financial sector targeted by APT group",
        "intrusion_set": {
            "name": "APT-ShadowByte",
            "aliases": ["ShadowByte", "FinancialHunter"],
            "motivation": "Financial gain",
        },
        "ttps": [
            {"technique": "T1566.001", "name": "Spear-phishing Attachment"},
            {"technique": "T1071.001", "name": "Web Protocols"},
        ],
    }


@pytest.fixture
def gen():
    return STIXGenerator(config={})


def test_create_intrusion_set_has_name_and_aliases(gen, threat_data):
    obj = gen.create_intrusion_set(threat_data)
    assert obj.type == "intrusion-set"
    assert obj.name == "APT-ShadowByte"
    assert "ShadowByte" in obj.aliases


def test_create_campaign_has_name(gen, threat_data):
    obj = gen.create_campaign(threat_data)
    assert obj.type == "campaign"
    assert obj.name == "Operation ShadowByte"


def test_create_attack_patterns_one_per_ttp(gen, threat_data):
    patterns = gen.create_attack_patterns(threat_data["ttps"])
    assert len(patterns) == 2
    techniques = {p.external_references[0]["external_id"] for p in patterns}
    assert techniques == {"T1566.001", "T1071.001"}
    assert all(p.type == "attack-pattern" for p in patterns)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_stix_generator.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'src.stix_generator'`.

- [ ] **Step 3: Implement first three creators**

`src/stix_generator.py`:
```python
from dateutil import parser as date_parser
from stix2 import (
    AttackPattern,
    Bundle,
    Campaign,
    ExternalReference,
    Indicator,
    IntrusionSet,
    Relationship,
)


class STIXGenerator:
    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def create_intrusion_set(self, data: dict) -> IntrusionSet:
        intr = data.get("intrusion_set", {})
        kwargs = {
            "name": intr.get("name", "Unknown"),
            "aliases": intr.get("aliases", []) or None,
        }
        if intr.get("motivation"):
            kwargs["primary_motivation"] = intr["motivation"]
        return IntrusionSet(**{k: v for k, v in kwargs.items() if v is not None})

    def create_campaign(self, data: dict) -> Campaign:
        first_seen = None
        if data.get("date"):
            first_seen = date_parser.parse(data["date"])
        kwargs = {
            "name": data.get("campaign_name", "Unnamed Campaign"),
            "description": data.get("description"),
            "first_seen": first_seen,
        }
        return Campaign(**{k: v for k, v in kwargs.items() if v is not None})

    def create_attack_patterns(self, ttps: list[dict]) -> list[AttackPattern]:
        patterns = []
        for t in ttps:
            ref = ExternalReference(
                source_name="mitre-attack",
                external_id=t["technique"],
            )
            patterns.append(AttackPattern(name=t["name"], external_references=[ref]))
        return patterns
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_stix_generator.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/stix_generator.py tests/test_stix_generator.py
git commit -m "feat(stix_generator): create IntrusionSet, Campaign, AttackPatterns"
```

---

## Task 9: STIXGenerator — Indicators with proper STIX patterns

**Files:**
- Modify: `src/stix_generator.py`
- Modify: `tests/test_stix_generator.py`

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_stix_generator.py`:
```python
def test_create_indicators_uses_correct_patterns(gen):
    iocs = [
        {"value": "192.168.1.100", "type": "ipv4", "risk_score": 75, "confidence": 50, "tags": []},
        {"value": "evil.com", "type": "domain", "risk_score": 80, "confidence": 50, "tags": []},
        {"value": "5d41402abc4b2a76b9719d911017c592", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},
        {"value": "http://evil.com/p", "type": "url", "risk_score": 90, "confidence": 50, "tags": []},
        {"value": "attacker@evil.com", "type": "email", "risk_score": 60, "confidence": 50, "tags": []},
    ]
    inds = gen.create_indicators(iocs)
    patterns = [i.pattern for i in inds]
    assert "[ipv4-addr:value = '192.168.1.100']" in patterns
    assert "[domain-name:value = 'evil.com']" in patterns
    assert "[file:hashes.MD5 = '5d41402abc4b2a76b9719d911017c592']" in patterns
    assert "[url:value = 'http://evil.com/p']" in patterns
    assert "[email-addr:value = 'attacker@evil.com']" in patterns
    assert all(i.type == "indicator" for i in inds)


def test_create_indicators_picks_hash_algorithm_by_length(gen):
    iocs = [
        {"value": "5d41402abc4b2a76b9719d911017c592", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},                          # MD5
        {"value": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},                  # SHA1
        {"value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},  # SHA256
    ]
    patterns = [i.pattern for i in gen.create_indicators(iocs)]
    assert any("hashes.MD5" in p for p in patterns)
    assert any("hashes.'SHA-1'" in p for p in patterns)
    assert any("hashes.'SHA-256'" in p for p in patterns)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_stix_generator.py -v`
Expected: 2 new tests fail with `AttributeError: ... 'create_indicators'`.

- [ ] **Step 3: Implement create_indicators**

Add inside `STIXGenerator` (in `src/stix_generator.py`):
```python
    @staticmethod
    def _pattern_for(ioc: dict) -> str | None:
        value = ioc["value"].replace("'", "\\'")
        ioc_type = ioc["type"]
        if ioc_type == "ipv4":
            return f"[ipv4-addr:value = '{value}']"
        if ioc_type == "domain":
            return f"[domain-name:value = '{value}']"
        if ioc_type == "url":
            return f"[url:value = '{value}']"
        if ioc_type == "email":
            return f"[email-addr:value = '{value}']"
        if ioc_type == "hash":
            length = len(ioc["value"])
            algo = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'"}.get(length)
            if algo is None:
                return None
            return f"[file:hashes.{algo} = '{value}']"
        return None

    def create_indicators(self, iocs: list[dict]) -> list[Indicator]:
        indicators = []
        for ioc in iocs:
            pattern = self._pattern_for(ioc)
            if pattern is None:
                continue
            labels = ["malicious-activity"]
            indicators.append(Indicator(
                name=f"{ioc['type']}: {ioc['value']}",
                pattern=pattern,
                pattern_type="stix",
                indicator_types=labels,
                confidence=int(ioc.get("confidence", 50)),
                labels=labels,
            ))
        return indicators
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_stix_generator.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/stix_generator.py tests/test_stix_generator.py
git commit -m "feat(stix_generator): build Indicators with typed STIX patterns"
```

---

## Task 10: STIXGenerator — Relationships and full Bundle

**Files:**
- Modify: `src/stix_generator.py`
- Modify: `tests/test_stix_generator.py`

- [ ] **Step 1: Add the failing tests**

Append to `tests/test_stix_generator.py`:
```python
import json

from stix2 import parse


def test_generate_bundle_contains_all_object_types(gen, threat_data):
    enriched_iocs = [
        {"value": "192.168.1.100", "type": "ipv4", "risk_score": 75, "confidence": 50, "tags": []},
        {"value": "evil.com", "type": "domain", "risk_score": 80, "confidence": 50, "tags": []},
    ]
    bundle = gen.generate_bundle(threat_data, enriched_iocs)
    types = {o.type for o in bundle.objects}
    assert {"intrusion-set", "campaign", "attack-pattern", "indicator", "relationship"} <= types


def test_bundle_has_expected_relationships(gen, threat_data):
    enriched_iocs = [
        {"value": "192.168.1.100", "type": "ipv4", "risk_score": 75, "confidence": 50, "tags": []},
    ]
    bundle = gen.generate_bundle(threat_data, enriched_iocs)
    rels = [o for o in bundle.objects if o.type == "relationship"]
    rel_types = {r.relationship_type for r in rels}
    assert {"attributed-to", "uses", "indicates"} <= rel_types


def test_bundle_round_trips_through_stix_parse(gen, threat_data, tmp_path):
    enriched_iocs = [
        {"value": "192.168.1.100", "type": "ipv4", "risk_score": 75, "confidence": 50, "tags": []},
    ]
    bundle = gen.generate_bundle(threat_data, enriched_iocs)
    p = tmp_path / "b.json"
    p.write_text(bundle.serialize())
    parsed = parse(p.read_text())
    assert parsed.type == "bundle"
    assert len(parsed.objects) == len(bundle.objects)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_stix_generator.py -v`
Expected: 3 new tests fail with `AttributeError: ... 'generate_bundle'` / `'create_relationships'`.

- [ ] **Step 3: Implement create_relationships and generate_bundle**

Add inside `STIXGenerator`:
```python
    def create_relationships(self, objects: dict) -> list[Relationship]:
        rels: list[Relationship] = []
        campaign = objects["campaign"]
        intrusion_set = objects["intrusion_set"]
        attack_patterns = objects["attack_patterns"]
        indicators = objects["indicators"]

        rels.append(Relationship(
            relationship_type="attributed-to",
            source_ref=campaign.id,
            target_ref=intrusion_set.id,
        ))
        for ap in attack_patterns:
            rels.append(Relationship(
                relationship_type="uses",
                source_ref=campaign.id,
                target_ref=ap.id,
            ))
        for ind in indicators:
            rels.append(Relationship(
                relationship_type="indicates",
                source_ref=ind.id,
                target_ref=campaign.id,
            ))
        return rels

    def generate_bundle(self, threat_data: dict, enriched_iocs: list[dict]) -> Bundle:
        intrusion_set = self.create_intrusion_set(threat_data)
        campaign = self.create_campaign(threat_data)
        attack_patterns = self.create_attack_patterns(threat_data.get("ttps", []))
        indicators = self.create_indicators(enriched_iocs)
        relationships = self.create_relationships({
            "campaign": campaign,
            "intrusion_set": intrusion_set,
            "attack_patterns": attack_patterns,
            "indicators": indicators,
        })
        all_objects = [intrusion_set, campaign, *attack_patterns, *indicators, *relationships]
        return Bundle(objects=all_objects, allow_custom=False)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_stix_generator.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add src/stix_generator.py tests/test_stix_generator.py
git commit -m "feat(stix_generator): relationships and full bundle assembly"
```

---

## Task 11: main.py — CLI orchestration

**Files:**
- Create: `src/main.py`

- [ ] **Step 1: Write the failing smoke test**

Create `tests/test_main.py`:
```python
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_main.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'src.main'`.

- [ ] **Step 3: Implement main.run + CLI entry**

`src/main.py`:
```python
import argparse
import json
import logging
import sys
from pathlib import Path

from src.ioc_processor import IOCProcessor
from src.stix_generator import STIXGenerator
from src.utils import load_config, read_csv_iocs, read_json, setup_logging


log = logging.getLogger("cti")


def _merge_sources(threat_data: dict, csv_rows: list[dict]) -> list[dict]:
    iocs = list(threat_data.get("iocs", []))
    for row in csv_rows:
        iocs.append({
            "value": row["indicator"],
            "confidence": row.get("confidence", ""),
            "tags": row.get("tags", []),
            "context": "",
        })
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

        merged = _merge_sources(threat_data, csv_rows)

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
```

- [ ] **Step 4: Run all tests**

Run: `pytest -v`
Expected: every test passes.

- [ ] **Step 5: Smoke-run against real input files**

Run: `python -m src.main --config config.yml --log-level INFO` after first patching `config.yml` for local paths (next step).

- [ ] **Step 6: Commit**

```bash
git add src/main.py tests/test_main.py
git commit -m "feat(main): CLI orchestrator wiring processor + STIX generator"
```

---

## Task 12: Local sample run (produce sample outputs)

**Files:**
- Modify (temporarily for local run): use a local override; do **not** edit `config.yml` since the container expects `/data` and `/output`.

- [ ] **Step 1: Create a local override config**

Create `config.local.yml`:
```yaml
input:
  threat_data: "data/threat_data.json"
  ioc_feed: "data/ioc_feed.csv"
output:
  enriched_iocs: "output/enriched_iocs.json"
  stix_bundle: "output/threat_bundle.json"
processing:
  min_confidence: 50
  enable_enrichment: true
```

- [ ] **Step 2: Run the pipeline locally**

Run: `python -m src.main --config config.local.yml --log-level INFO`
Expected stdout includes: `Loaded 5 IOCs from threat_data + 3 from CSV`, `Wrote output/threat_bundle.json (>0 STIX objects)`. Exit code 0.

- [ ] **Step 3: Validate the produced bundle**

Run:
```bash
python -c "import json; from stix2 import parse; b = parse(open('output/threat_bundle.json').read()); print('OK', len(b.objects))"
```
Expected: `OK <N>` where N >= 5 (intrusion-set + campaign + 2 attack-patterns + ≥1 indicator + relationships).

- [ ] **Step 4: Inspect enriched_iocs.json**

Run: `cat output/enriched_iocs.json | python -m json.tool | head -40`
Expected: list of objects with `value`, `type`, `confidence`, `risk_score`, `tags`.

- [ ] **Step 5: Add `config.local.yml` to .gitignore and commit sample outputs**

Append to `.gitignore`:
```
config.local.yml
```
Then:
```bash
git add output/enriched_iocs.json output/threat_bundle.json .gitignore
git commit -m "chore: include sample outputs from a local pipeline run"
```

---

## Task 13: Dockerfile

**Files:**
- Create: `Dockerfile`

- [ ] **Step 1: Write the Dockerfile**

```dockerfile
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN useradd -m -u 1000 ctiuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY config.yml ./config.yml
COPY entrypoint.sh ./entrypoint.sh
RUN chmod +x entrypoint.sh

RUN mkdir -p /data /output && \
    chown -R ctiuser:ctiuser /app /data /output

USER ctiuser

VOLUME ["/data", "/output"]

ENTRYPOINT ["./entrypoint.sh"]
CMD ["--config", "config.yml"]
```

- [ ] **Step 2: Build the image**

Run: `docker build -t cti-connector:1.0 .`
Expected: build succeeds; final line `Successfully tagged cti-connector:1.0`.

- [ ] **Step 3: Commit**

```bash
git add Dockerfile
git commit -m "feat(docker): add Dockerfile with non-root user and /data /output volumes"
```

---

## Task 14: entrypoint.sh

**Files:**
- Create: `entrypoint.sh`

- [ ] **Step 1: Write the script**

```bash
#!/bin/bash
set -euo pipefail

echo "[INFO] Starting CTI STIX Processor..."

if [ ! -d "/data" ]; then
    echo "[ERROR] /data directory not found"
    exit 1
fi

if [ ! -d "/output" ]; then
    echo "[ERROR] /output directory not found"
    exit 1
fi

if [ ! -r "/data/threat_data.json" ]; then
    echo "[ERROR] /data/threat_data.json missing or unreadable"
    exit 1
fi

if [ ! -r "/data/ioc_feed.csv" ]; then
    echo "[ERROR] /data/ioc_feed.csv missing or unreadable"
    exit 1
fi

echo "[INFO] Inputs validated. Running pipeline..."
python -m src.main "$@"
exit_code=$?

if [ $exit_code -eq 0 ]; then
    echo "[SUCCESS] Processing completed successfully"
else
    echo "[ERROR] Processing failed with exit code $exit_code"
fi

exit $exit_code
```

- [ ] **Step 2: Mark executable and rebuild image**

Run:
```bash
chmod +x entrypoint.sh
docker build -t cti-connector:1.0 .
```
Expected: build succeeds.

- [ ] **Step 3: Run the container end-to-end**

Run:
```bash
rm -f output/enriched_iocs.json output/threat_bundle.json
docker run --rm \
  -v "$(pwd)/data":/data:ro \
  -v "$(pwd)/output":/output \
  cti-connector:1.0
```
Expected stdout: `[INFO] Starting...`, `[INFO] Inputs validated...`, pipeline INFO logs, `[SUCCESS] Processing completed successfully`. Exit code 0.

- [ ] **Step 4: Verify outputs were generated by container**

Run: `ls -la output/ && python -c "import json,stix2; print('objs', len(stix2.parse(open('output/threat_bundle.json').read()).objects))"`
Expected: both JSON files present; objects count > 0.

- [ ] **Step 5: Commit**

```bash
git add entrypoint.sh output/enriched_iocs.json output/threat_bundle.json
git commit -m "feat(docker): add entrypoint.sh with input validation and exit codes"
```

---

## Task 15: README.md

**Files:**
- Create: `README.md`

- [ ] **Step 1: Write the README**

````markdown
# CTI STIX Connector

A containerized Python CLI that ingests threat intel from a JSON campaign file
and a CSV IOC feed, classifies and enriches the IOCs, and emits a valid
STIX 2.1 bundle.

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

## Usage

```bash
# Build
docker build -t cti-connector:1.0 .

# Run (mount inputs read-only and outputs read-write)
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

### Tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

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

Three single-responsibility modules. `utils` has no business logic; the two
domain modules don't know about each other. `main` is the only place that
knows about file paths and CLI.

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
````

- [ ] **Step 2: Commit**

```bash
git add README.md
git commit -m "docs: add README with usage, config, decisions, and OpenCTI notes"
```

---

## Task 16: Final verification pass

- [ ] **Step 1: Full test suite**

Run: `pytest -v`
Expected: all tests pass.

- [ ] **Step 2: Clean rebuild and full container run**

Run:
```bash
rm -rf output/*.json
docker build -t cti-connector:1.0 .
docker run --rm \
  -v "$(pwd)/data":/data:ro \
  -v "$(pwd)/output":/output \
  cti-connector:1.0
```
Expected: `[SUCCESS] Processing completed successfully`, both output files present.

- [ ] **Step 3: STIX validation**

Run:
```bash
python -c "import json; from stix2 import parse; b = parse(open('output/threat_bundle.json').read()); print('Valid STIX bundle with', len(b.objects), 'objects')"
```
Expected: `Valid STIX bundle with N objects` (N ≥ 5).

- [ ] **Step 4: Final commit**

```bash
git add -A
git commit -m "chore: regenerate sample outputs after final verification" --allow-empty
```

---

## Self-review notes

- **Spec coverage:** classify (5 types + defanged) ✓, enrich + risk score ✓, STIX objects (intrusion-set, campaign, attack-pattern, indicator, relationship) ✓, STIX patterns per type incl. hash sub-algorithm ✓, Dockerfile (`python:3.11-slim`, non-root `ctiuser` UID 1000, volumes, entrypoint) ✓, entrypoint.sh (`set -e`, validate dirs/files, exit codes, INFO/ERROR/SUCCESS logs) ✓, requirements.txt with pinned versions ✓, README sections (install/usage/config/decisions/limitations/OpenCTI) ✓, sample outputs in `output/` ✓, optional `utils.py` ✓, optional `.dockerignore` and `.gitignore` ✓, optional CLI argparse ✓, optional unit tests ✓.
- **No placeholders:** every step contains real code or the exact command to run.
- **Type consistency:** IOC dict shape (`value`, `type`, `context`, `confidence`, `tags`, `risk_score`) is consistent across `enrich_ioc`, `process_all`, `_pattern_for`, `create_indicators`, and the JSON written by `main.run`.
