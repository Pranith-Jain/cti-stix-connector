"""Tests for src/sources/mti.py.

We never hit mythreatintel.com from CI — every test stubs the HTTP layer
via monkeypatch on `requests.get`. Coverage targets the normalizers and
the per-source error fan-out behaviour, which is where the actual bugs
live.
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock

import pytest

from src.sources import mti as mti_mod


@pytest.fixture(autouse=True)
def _restore_env(monkeypatch):
    """Make every test start from a clean MTI_API_KEY env."""
    monkeypatch.delenv("MTI_API_KEY", raising=False)
    yield


def _fake_response(*, status=200, body=None) -> MagicMock:
    m = MagicMock()
    m.status_code = status
    m.ok = 200 <= status < 300
    m.text = ""
    m.json.return_value = body or {"items": []}
    return m


def test_returns_empty_when_no_key(monkeypatch, caplog):
    monkeypatch.setattr(mti_mod, "requests", MagicMock())
    out = mti_mod.fetch_mti(sources=["leaks"])
    assert out == []
    assert any("MTI_API_KEY not set" in r.message for r in caplog.records)


def test_unknown_source_is_skipped(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    monkeypatch.setattr(mti_mod, "requests", MagicMock())
    out = mti_mod.fetch_mti(sources=["something-nonsense"])
    assert out == []


def test_normalizes_leak_row(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(
        body={"items": [{"domain": "victim.example", "title": "100k records", "confidence": 70, "tags": ["sql"]}]}
    )
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    out = mti_mod.fetch_mti(sources=["leaks"])
    assert out == [{
        "value": "victim.example",
        "type": "domain",
        "confidence": 70,
        "tags": ["sql"],
        "context": "100k records",
    }]


def test_normalizes_cve_row_with_severity_floor(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(
        body={"items": [{"cve": "cve-2024-12345", "severity": "Critical", "description": "RCE", "tags": ["exploit"]}]}
    )
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    out = mti_mod.fetch_mti(sources=["cve"])
    assert out == [{
        "value": "CVE-2024-12345",
        "type": "cve",
        "confidence": 95,  # critical floor
        "tags": ["exploit", "critical"],
        "context": "RCE",
    }]


def test_rejects_malformed_cve_row(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(body={"items": [{"cve": "not-a-cve", "severity": "high"}]})
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    out = mti_mod.fetch_mti(sources=["cve"])
    assert out == []


def test_per_source_error_skipped_by_default(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(status=500, body={})
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    # Default on_source_error='skip' — should return [] not raise.
    out = mti_mod.fetch_mti(sources=["leaks"])
    assert out == []


def test_per_source_error_raises_when_strict(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(status=500, body={})
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    with pytest.raises(mti_mod.MtiSourceError):
        mti_mod.fetch_mti(sources=["leaks"], on_source_error="raise")


def test_unauthorized_raises_with_clear_message(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "bad-key")
    fake_requests = MagicMock()
    fake_requests.get.return_value = _fake_response(status=401)
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    with pytest.raises(mti_mod.MtiSourceError, match="401"):
        mti_mod.fetch_mti(sources=["leaks"], on_source_error="raise")


def test_multi_source_aggregation(monkeypatch):
    monkeypatch.setenv("MTI_API_KEY", "test-key")
    fake_requests = MagicMock()
    responses = [
        _fake_response(body={"items": [{"domain": "leak.example", "title": "x"}]}),
        _fake_response(body={"items": [{"cve": "CVE-2024-0001", "severity": "low"}]}),
        _fake_response(body={"items": [{"group_id": "FIN7"}]}),
    ]
    fake_requests.get.side_effect = responses
    fake_requests.exceptions.RequestException = Exception
    monkeypatch.setattr(mti_mod, "requests", fake_requests)
    out = mti_mod.fetch_mti(sources=["leaks", "cve", "groups"])
    assert {row["type"] for row in out} == {"domain", "cve", "intrusion_set"}
    assert len(out) == 3
