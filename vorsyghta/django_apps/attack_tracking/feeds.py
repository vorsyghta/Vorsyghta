"""Live vulnerability feed ingestion — NVD, CISA KEV, EPSS.

Fetches upstream data, upserts it into ``VulnerabilityFeedRecord`` for a
tenant, and records a ``FeedSyncRun`` audit row per run. No fabricated data:
if an upstream is unreachable the run is recorded as ``failed`` and no rows
are invented.

Sources
    NVD    https://services.nvd.nist.gov/rest/json/cves/2.0
           — CVE id, description, CVSS, CWE, CPE, published/modified.
    KEV    https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
           — actively-exploited catalogue: date added, due date, ransomware use,
             required action.
    EPSS   https://api.first.org/data/v1/epss?cve=A,B,...
           — exploit probability score and percentile per CVE.

Caching: raw upstream payloads are cached in Redis (``REDIS_URL``) with a TTL,
falling back to an in-process cache, so repeated page loads do not hammer the
public APIs. Without Redis the ingest still works, just uncached.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

import httpx

logger = logging.getLogger(__name__)

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_CATALOGUE_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_API_URL = "https://api.first.org/data/v1/epss"

# Refresh windows. KEV changes at most daily; NVD results are filtered by
# publish window on each call, so the wide window is the KEV catalogue itself.
KEV_CACHE_TTL_SECONDS = 2 * 3600
EPSS_CACHE_TTL_SECONDS = 60 * 60
REQUEST_TIMEOUT_SECONDS = 30

# NVD rejects date windows wider than 120 days.
NVD_MAX_WINDOW_DAYS = 110

# NVD public API rate limit: 5 requests per rolling 30 seconds.
NVD_RATE_LIMIT_DELAY = 6.5  # seconds between requests to stay under 5/30s

_CACHE_KEY_PREFIX = "vorsyghta:feed:"
_LOCAL_CACHE: Dict[str, Dict[str, Any]] = {}


class FeedSourceError(RuntimeError):
    """An upstream feed could not be reached or parsed."""


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def _cache_get(key: str, ttl_seconds: int) -> Optional[Any]:
    """Return cached payload if present and fresh, else ``None``."""
    entry = _LOCAL_CACHE.get(key)
    if entry is None:
        return None
    if time.monotonic() - entry["fetched_at_monotonic"] >= ttl_seconds:
        _LOCAL_CACHE.pop(key, None)
        return None

    redis_client = _redis_or_none()
    if redis_client is None:
        return entry["payload"]

    try:
        raw = redis_client.get(f"{_CACHE_KEY_PREFIX}{key}")
    except Exception as exc:  # Redis down: local cache is still valid
        logger.debug("Redis cache read failed for %s: %s", key, exc)
        return entry["payload"]
    if raw is None:
        return entry["payload"]
    import json

    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return entry["payload"]


def _cache_set(key: str, payload: Any, ttl_seconds: int) -> None:
    _LOCAL_CACHE[key] = {"payload": payload, "fetched_at_monotonic": time.monotonic()}
    redis_client = _redis_or_none()
    if redis_client is None:
        return
    try:
        import json

        redis_client.setex(f"{_CACHE_KEY_PREFIX}{key}", ttl_seconds, json.dumps(payload))
    except Exception as exc:
        logger.debug("Redis cache write failed for %s: %s", key, exc)


def _redis_or_none():
    redis_url = os.getenv("REDIS_URL")
    if not redis_url:
        return None
    try:
        import redis as redis_lib

        return redis_lib.from_url(
            redis_url,
            decode_responses=True,
            socket_timeout=5,
            socket_connect_timeout=5,
        )
    except Exception as exc:
        logger.debug("Redis client unavailable: %s", exc)
        return None


def clear_feed_cache() -> None:
    """Drop cached upstream payloads (used by tests and forced refreshes)."""
    _LOCAL_CACHE.clear()


# ---------------------------------------------------------------------------
# Parsing helpers — upstream payload shapes are external, so parse defensively
# ---------------------------------------------------------------------------

def _parse_nvd_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse an NVD ISO timestamp into a UTC-aware datetime."""
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # NVD sends naive UTC; store it aware so timezone support stays happy.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value.strip()[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _severity_of(cvss_score: Optional[float]) -> Optional[str]:
    if cvss_score is None:
        return None
    if cvss_score >= 9.0:
        return "CRITICAL"
    if cvss_score >= 7.0:
        return "HIGH"
    if cvss_score >= 4.0:
        return "MEDIUM"
    if cvss_score > 0:
        return "LOW"
    return "NONE"


def _parse_nvd_cve(cve: Dict[str, Any]) -> Dict[str, Any]:
    """Extract the fields the UI needs from one NVD ``vulnerabilities[]`` item."""
    descriptions = cve.get("descriptions") or []
    description = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        "",
    )

    metrics = cve.get("metrics") or {}
    cvss_list = (
        metrics.get("cvssMetricV31")
        or metrics.get("cvssMetricV30")
        or metrics.get("cvssMetricV2")
        or []
    )
    cvss_score: Optional[float] = None
    if cvss_list:
        try:
            cvss_score = float(cvss_list[0].get("cvssData", {}).get("baseScore"))
        except (TypeError, ValueError):
            cvss_score = None

    cwe_ids: List[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = desc.get("value", "")
            if value and value.upper().startswith("CWE-"):
                cwe_ids.append(value)

    affected_products: List[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for cpe in node.get("cpeMatch") or []:
                criteria = cpe.get("criteria")
                if criteria:
                    affected_products.append(criteria)

    references = [
        ref.get("url", "")
        for ref in cve.get("references") or []
        if ref.get("url")
    ]

    return {
        "cve_id": cve.get("id", ""),
        "description": description,
        "cvss_score": cvss_score,
        "cwe_ids": cwe_ids,
        "affected_products": affected_products[:20],
        "references": references[:10],
        "published": _parse_nvd_timestamp(cve.get("published")),
        "modified": _parse_nvd_timestamp(cve.get("lastModified")),
    }


# ---------------------------------------------------------------------------
# Upstream fetchers
# ---------------------------------------------------------------------------

async def fetch_kev_catalogue() -> List[Dict[str, Any]]:
    """Return the CISA KEV catalogue entries (cached)."""
    cached = _cache_get("kev", KEV_CACHE_TTL_SECONDS)
    if cached is not None:
        return cached

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
        resp = await client.get(KEV_CATALOGUE_URL)
        if resp.status_code != 200:
            raise FeedSourceError(f"CISA KEV returned HTTP {resp.status_code}")
        payload = resp.json()

    entries = payload.get("vulnerabilities") or []
    _cache_set("kev", entries, KEV_CACHE_TTL_SECONDS)
    return entries


async def fetch_recent_nvd_cves(days: int = 7) -> List[Dict[str, Any]]:
    """Return NVD CVEs published within the last ``days`` (window-capped)."""
    window = max(1, min(days, NVD_MAX_WINDOW_DAYS))
    cache_key = f"nvd_recent:{window}"
    cached = _cache_get(cache_key, KEV_CACHE_TTL_SECONDS)
    if cached is not None:
        return cached

    end = datetime.now(timezone.utc)
    start = end - timedelta(days=window)
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
        resp = await client.get(
            NVD_BASE,
            params={
                "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "resultsPerPage": 2000,
            },
        )
        if resp.status_code != 200:
            raise FeedSourceError(f"NVD returned HTTP {resp.status_code}")
        payload = resp.json()

    vulns = payload.get("vulnerabilities") or []
    _cache_set(cache_key, vulns, KEV_CACHE_TTL_SECONDS)
    return vulns


async def fetch_nvd_cves_by_id(cve_ids: List[str]) -> List[Dict[str, Any]]:
    """Return NVD records for specific CVEs.

    Backfills CVSS/CWE detail for KEV entries whose CVE predates the recent
    publish window, so an actively-exploited CVE is never a bare label.
    """
    wanted = [c for c in dict.fromkeys(cve_ids) if c]
    if not wanted:
        return []

    cache_key = f"nvd_by_id:{','.join(wanted[:20])}"
    cached = _cache_get(cache_key, KEV_CACHE_TTL_SECONDS)
    if cached is not None:
        return cached

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
        resp = await client.get(NVD_BASE, params={"cveId": wanted[:20]})
    if resp.status_code == 429:
        raise FeedSourceError("NVD rate limited (HTTP 429)")
    if resp.status_code != 200:
        raise FeedSourceError(f"NVD returned HTTP {resp.status_code}")

    vulns = resp.json().get("vulnerabilities") or []
    _cache_set(cache_key, vulns, KEV_CACHE_TTL_SECONDS)
    return vulns


async def fetch_epss_scores(cve_ids: Iterable[str]) -> Dict[str, Dict[str, Optional[str]]]:
    """Return ``{cve_id: {"epss": ..., "percentile": ...}}`` for the given CVEs."""
    wanted = [c for c in dict.fromkeys(cve_ids) if c]
    if not wanted:
        return {}

    cache_key = f"epss:{','.join(wanted[:200])}"
    cached = _cache_get(cache_key, EPSS_CACHE_TTL_SECONDS)
    if cached is not None:
        return cached

    # EPSS accepts comma-separated CVE ids; batch to stay well under URL limits.
    scores: Dict[str, Dict[str, Optional[str]]] = {}
    for start in range(0, len(wanted), 100):
        batch = wanted[start : start + 100]
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
            resp = await client.get(
                EPSS_API_URL,
                params={"cve": ",".join(batch), "scope": "time-series=0"},
            )
        if resp.status_code != 200:
            raise FeedSourceError(f"EPSS API returned HTTP {resp.status_code}")
        for item in resp.json().get("data") or []:
            cve_id = item.get("cve")
            if cve_id:
                scores[cve_id] = {
                    "epss": item.get("epss"),
                    "percentile": item.get("percentile"),
                }

    _cache_set(cache_key, scores, EPSS_CACHE_TTL_SECONDS)
    return scores


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

def _kev_index(entries: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {entry.get("cveID", "").upper(): entry for entry in entries if entry.get("cveID")}


def _blank_record(cve_id: str, kev_entry: Dict[str, Any]) -> Dict[str, Any]:
    """A skeleton record for a CVE the publish window missed (KEV-only)."""
    return {
        "cve_id": cve_id,
        "description": kev_entry.get("shortDescription", ""),
        "cvss_score": None,
        "cwe_ids": [],
        "affected_products": [],
        "references": [],
        "published": None,
        "modified": None,
    }


async def _gather_feed_data(days: int, kev_only: bool) -> Dict[str, Any]:
    """Fetch upstream payloads (async) and merge them into one record set.

    Kept separate from database writes: Django's ORM refuses to run inside an
    async context, so ``ingest_vulnerability_feed`` gathers here and then
    writes synchronously.
    """
    kev_entries: List[Dict[str, Any]] = []
    nvd_vulns: List[Dict[str, Any]] = []
    errors: List[str] = []
    sources_contributed: List[str] = []

    try:
        kev_entries = await fetch_kev_catalogue()
        sources_contributed.append("kev")
    except Exception as exc:
        errors.append(f"kev: {exc}")
        logger.warning("KEV catalogue fetch failed: %s", exc)

    if not kev_only:
        try:
            nvd_vulns = await fetch_recent_nvd_cves(days=days)
            sources_contributed.append("nvd")
        except Exception as exc:
            errors.append(f"nvd: {exc}")
            logger.warning("NVD fetch failed: %s", exc)

    kev = _kev_index(kev_entries)

    # Start from the wider list (recent CVEs), then add anything KEV knows
    # about that the window missed so the feed never drops an active threat.
    records: Dict[str, Dict[str, Any]] = {}
    for item in nvd_vulns:
        parsed = _parse_nvd_cve(item.get("cve") or {})
        if parsed["cve_id"]:
            records[parsed["cve_id"]] = parsed
    for cve_id, kev_entry in kev.items():
        records.setdefault(cve_id, _blank_record(cve_id, kev_entry))

    # Backfill NVD detail (CVSS, CWE, products) for KEV-only CVEs — actively
    # exploited threats must not display as bare labels. Respect NVD's public
    # rate limit (5 req / 30s) by pacing requests and capping the backfill
    # window to recently-added KEV entries (last 180 days by default).
    stubs = [
        cve_id
        for cve_id, rec in records.items()
        if rec.get("cvss_score") is None and not rec.get("cwe_ids")
    ]

    # Limit backfill to recently-added KEV entries (configurable via env).
    # The operator-facing "current threats" feed cares most about new exploits.
    backfill_days_env = os.getenv("THREAT_FEED_BACKFILL_DAYS", "180")
    try:
        backfill_days = max(int(backfill_days_env), 1)
    except (TypeError, ValueError):
        backfill_days = 180

    recent_kev = {
        cve_id
        for cve_id, entry in _kev_index(
            [e for e in kev.values() if _parse_date(e.get("dateAdded"))]
        ).items()
        if _parse_date(entry.get("dateAdded"))
        and _parse_date(entry.get("dateAdded")) >= datetime.now(timezone.utc) - timedelta(days=backfill_days)
    }
    stubs = [c for c in stubs if c in recent_kev]

    for start in range(0, len(stubs), 20):
        batch = stubs[start : start + 20]
        try:
            for item in await fetch_nvd_cves_by_id(batch):
                parsed = _parse_nvd_cve(item.get("cve") or {})
                if parsed["cve_id"] and parsed["cve_id"] in records:
                    records[parsed["cve_id"]].update(
                        {k: v for k, v in parsed.items() if v}
                    )
        except Exception as exc:
            errors.append(f"nvd-backfill: {exc}")
            logger.warning("NVD backfill failed for %s: %s", batch, exc)

        # NVD public rate limit: 5 requests per 30 seconds.
        if start + 20 < len(stubs):
            await asyncio.sleep(6.5)

    epss_scores: Dict[str, Dict[str, Optional[str]]] = {}
    if records:
        # EPSS enrichment is best-effort: the feed is still useful without it.
        try:
            epss_scores = await fetch_epss_scores(records.keys())
            if epss_scores:
                sources_contributed.append("epss")
        except Exception as exc:
            errors.append(f"epss: {exc}")
            logger.warning("EPSS fetch failed: %s", exc)

    return {
        "records": records,
        "epss_scores": epss_scores,
        "kev": _kev_index(kev_entries),
        "sources": sources_contributed,
        "errors": errors,
    }


def ingest_vulnerability_feed(
    tenant_id: str,
    days: int = 7,
    kev_only: bool = False,
) -> Dict[str, Any]:
    """Refresh the tenant's vulnerability feed from NVD, KEV and EPSS.

    Synchronous: gathers upstream payloads on the event loop, then writes with
    the ORM. Returns a summary dict; on partial failure the sources that did
    respond still land in the database and ``errors`` names what failed.
    Never fabricates a record for data it could not fetch.
    """
    from django.utils import timezone as dj_timezone

    from vorsyghta.django_apps.attack_tracking.models import (
        FeedSyncRun,
        VulnerabilityFeedRecord,
    )

    run_started = dj_timezone.now()
    monotonic_start = time.monotonic()

    gathered = asyncio.run(_gather_feed_data(days=days, kev_only=kev_only))
    records: Dict[str, Dict[str, Any]] = gathered["records"]
    kev: Dict[str, Dict[str, Any]] = gathered["kev"]
    epss_scores: Dict[str, Dict[str, Optional[str]]] = gathered["epss_scores"]
    sources_contributed: List[str] = gathered["sources"]
    errors: List[str] = gathered["errors"]

    if not records:
        FeedSyncRun.objects.create(
            tenant_id=tenant_id,
            source="nvd+kev+epss",
            status="failed" if not sources_contributed else "success",
            records_seen=0,
            records_written=0,
            error="; ".join(errors) or None,
            duration_ms=int((time.monotonic() - monotonic_start) * 1000),
            started_at=run_started,
        )
        return {"written": 0, "seen": 0, "sources": sources_contributed, "errors": errors}

    written = 0
    for cve_id, parsed in records.items():
        kev_entry = kev.get(cve_id.upper())
        epss = epss_scores.get(cve_id) or {}
        epss_score = _float_or_none(epss.get("epss"))
        epss_percentile = _float_or_none(epss.get("percentile"))

        sources = ["nvd"] if parsed.get("published") else []
        if kev_entry is not None:
            sources.append("kev")
        if epss_score is not None:
            sources.append("epss")

        VulnerabilityFeedRecord.objects.update_or_create(
            tenant_id=tenant_id,
            cve_id=cve_id,
            defaults={
                "description": parsed.get("description") or None,
                "cvss_score": parsed.get("cvss_score"),
                "severity": _severity_of(parsed.get("cvss_score")),
                "published": parsed.get("published"),
                "modified": parsed.get("modified"),
                "cwe_ids": parsed.get("cwe_ids") or [],
                "affected_products": parsed.get("affected_products") or [],
                "references": parsed.get("references") or [],
                "epss_score": epss_score,
                "epss_percentile": epss_percentile,
                "is_known_exploited": kev_entry is not None,
                "kev_date_added": (
                    _parse_date(kev_entry.get("dateAdded")) if kev_entry else None
                ),
                "kev_due_date": (
                    _parse_date(kev_entry.get("dueDate")) if kev_entry else None
                ),
                "kev_ransomware_use": bool(
                    kev_entry
                    and kev_entry.get("knownRansomwareCampaignUse") == "Known"
                ),
                "kev_required_action": (
                    kev_entry.get("requiredAction") if kev_entry else None
                ),
                "sources": sources,
            },
        )
        written += 1

    FeedSyncRun.objects.create(
        tenant_id=tenant_id,
        source="nvd+kev+epss",
        status="success" if not errors else "partial",
        records_seen=len(records),
        records_written=written,
        error="; ".join(errors) or None,
        duration_ms=int((time.monotonic() - monotonic_start) * 1000),
        started_at=run_started,
    )

    return {
        "written": written,
        "seen": len(records),
        "sources": sources_contributed,
        "errors": errors,
    }


def _float_or_none(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None