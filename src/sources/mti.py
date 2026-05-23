"""MyThreatIntel (MTI) source for the connector.

Fetches structured intel from https://mythreatintel.com — the active
breach-listings, CVE-intelligence, and threat-group views — and normalizes
each row into the connector's ``{"value", "type", "confidence", "tags",
"context"}`` IoC shape so it merges cleanly with the JSON + CSV sources.

Authentication
--------------
The MTI API requires a key. The fetcher reads it from the ``MTI_API_KEY``
environment variable; pass it through the connector container via
``--env MTI_API_KEY=...`` or a ``.env`` file. When the key is missing the
fetcher logs a single warning and returns ``[]`` — the rest of the
pipeline still ships.

Sources
-------
Three MTI views are surfaced:

* ``leaks``     — active leak / breach listings being shopped now.
* ``cve``       — MTI's curated CVE intelligence with severity + actor.
* ``groups``    — threat-group activity rollups (campaigns, victims).

Each view emits a different shape; this module flattens all three into
the unified IoC record format the pipeline consumes. Anything that
doesn't fit cleanly (e.g., a group rollup with no concrete indicator)
goes into the ``context`` field as descriptive text and is dropped by
``IOCProcessor.process_all`` if it can't be classified.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Iterable

try:
    import requests
except ImportError:  # pragma: no cover - import-time guard
    requests = None  # type: ignore[assignment]


log = logging.getLogger("cti.mti")


DEFAULT_BASE_URL = "https://mythreatintel.com/api/v1"
DEFAULT_TIMEOUT_S = 15
DEFAULT_PER_SOURCE_LIMIT = 200


SUPPORTED_SOURCES = ("leaks", "cve", "groups")


class MtiSourceError(RuntimeError):
    """Raised on unrecoverable MTI fetch errors. Caller decides whether to
    swallow (continue with the other sources) or abort the whole run."""


def _get_api_key() -> str | None:
    key = os.environ.get("MTI_API_KEY", "").strip()
    return key or None


def _normalize_leak_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """A leak listing rarely carries a network indicator. We surface its
    title as ``context`` and let the processor decide whether to keep it
    (it won't, unless the title parses as a domain/URL/IP). Returns None
    for rows we can't represent without lying about the shape."""
    domain = (row.get("domain") or row.get("victim_domain") or "").strip()
    if not domain:
        return None
    return {
        "value": domain,
        "type": "domain",
        "confidence": int(row.get("confidence", 60)),
        "tags": [t for t in (row.get("tags") or ["leak", "breach"]) if t],
        "context": (row.get("title") or "").strip()[:240],
    }


def _normalize_cve_row(row: dict[str, Any]) -> dict[str, Any] | None:
    cve_id = (row.get("cve") or row.get("cve_id") or "").strip().upper()
    if not cve_id.startswith("CVE-"):
        return None
    sev = str(row.get("severity") or "").strip().lower()
    confidence_floor = {"critical": 95, "high": 80, "medium": 55, "low": 30}.get(sev, 50)
    return {
        "value": cve_id,
        "type": "cve",
        "confidence": confidence_floor,
        "tags": [t for t in (row.get("tags") or []) if t] + ([sev] if sev else []),
        "context": (row.get("description") or "")[:240],
    }


def _normalize_group_row(row: dict[str, Any]) -> dict[str, Any] | None:
    group_id = (row.get("group_id") or row.get("name") or "").strip()
    if not group_id:
        return None
    return {
        "value": group_id,
        "type": "intrusion_set",
        "confidence": 50,
        "tags": [t for t in (row.get("tags") or ["threat-actor"]) if t],
        "context": (row.get("description") or "")[:240],
    }


_NORMALIZERS = {
    "leaks": _normalize_leak_row,
    "cve": _normalize_cve_row,
    "groups": _normalize_group_row,
}


def _fetch_source(source: str, base_url: str, limit: int, timeout: float) -> list[dict[str, Any]]:
    """Single-source HTTP call. Raises ``MtiSourceError`` on hard failure."""
    if requests is None:
        raise MtiSourceError("'requests' is not installed — add it to requirements.txt")
    key = _get_api_key()
    if not key:
        log.warning("MTI_API_KEY not set — skipping MTI source '%s'", source)
        return []
    url = f"{base_url.rstrip('/')}/mti"
    params = {"source": source, "limit": str(limit)}
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {key}",
        "User-Agent": "cti-stix-connector/1.0 (+https://github.com/Pranith-Jain/cti-stix-connector)",
    }
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=timeout)
    except requests.exceptions.RequestException as e:
        raise MtiSourceError(f"network error fetching MTI '{source}': {e}") from e
    if resp.status_code == 401:
        raise MtiSourceError("MTI returned 401 — check MTI_API_KEY validity")
    if not resp.ok:
        raise MtiSourceError(f"MTI '{source}' returned {resp.status_code}: {resp.text[:200]}")
    try:
        body = resp.json()
    except ValueError as e:
        raise MtiSourceError(f"MTI '{source}' returned non-JSON body") from e
    items = body.get("items") or body.get("data") or []
    if not isinstance(items, list):
        raise MtiSourceError(f"MTI '{source}': expected list under 'items'/'data'")
    return items


def fetch_mti(
    sources: Iterable[str] = SUPPORTED_SOURCES,
    *,
    base_url: str = DEFAULT_BASE_URL,
    per_source_limit: int = DEFAULT_PER_SOURCE_LIMIT,
    timeout: float = DEFAULT_TIMEOUT_S,
    on_source_error: str = "skip",  # "skip" | "raise"
) -> list[dict[str, Any]]:
    """Fetch + normalize MTI rows into the connector's IoC shape.

    Parameters
    ----------
    sources:
        Which MTI views to pull. Defaults to all supported ones.
    base_url:
        Override the API base for self-hosted MTI mirrors / tests.
    per_source_limit:
        Cap rows requested per view.
    timeout:
        Per-request socket timeout.
    on_source_error:
        ``"skip"`` (default) logs and continues to the next source.
        ``"raise"`` re-raises ``MtiSourceError`` so the pipeline aborts.

    Returns
    -------
    list[dict]
        Normalized IoC dicts ready for ``_merge_sources()`` in main.py.
    """
    normalized: list[dict[str, Any]] = []
    for source in sources:
        if source not in SUPPORTED_SOURCES:
            log.warning("ignoring unknown MTI source '%s' (supported: %s)", source, SUPPORTED_SOURCES)
            continue
        try:
            rows = _fetch_source(source, base_url=base_url, limit=per_source_limit, timeout=timeout)
        except MtiSourceError as e:
            if on_source_error == "raise":
                raise
            log.warning("MTI '%s' fetch failed, continuing: %s", source, e)
            continue
        normalize = _NORMALIZERS[source]
        kept = 0
        for row in rows:
            out = normalize(row)
            if out is not None:
                normalized.append(out)
                kept += 1
        log.info("MTI '%s': fetched %d rows, normalized %d", source, len(rows), kept)
    return normalized
