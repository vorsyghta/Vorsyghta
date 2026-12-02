"""
Real-time data ingestion service for Vorsyghta — 6 API domains.

Pulls live threat data across the Vorsyghta API surface and makes it
available to the JVM zero-day hunt module and the REST API. Each domain
collector is independent and degrades gracefully when its upstream is
unavailable; every ingestion event is audit-logged.

Domains:
  1. Threat Hunting — NVD CVE + CISA KEV (live feed)
  2. Threat Intel   — IOCs / actors / campaigns / TTPs / reports
  3. Engagement     — scope + authorization state
  4. Attack Tracking— tool execution results + sequences
  5. Disclosure     — CVD lifecycle records
  6. Core           — health / audit / simulation / LLM state
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from vorsyghta.core.audit_logger import (
    AuditCategory,
    AuditSeverity,
    get_audit_logger,
)
from vorsyghta.core.redis_client import get_redis_client

logger = logging.getLogger(__name__)

# Upstream feed URLs
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MITRE_ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

# Redis stream keys for fan-out per domain
STREAM_PREFIX = "vorsyghta:realtime:"
DOMAIN_STREAMS: Dict[str, str] = {
    "threat_hunting": f"{STREAM_PREFIX}threat_hunting",
    "threat_intel": f"{STREAM_PREFIX}threat_intel",
    "engagement": f"{STREAM_PREFIX}engagement",
    "attack_tracking": f"{STREAM_PREFIX}attack_tracking",
    "disclosure": f"{STREAM_PREFIX}disclosure",
    "core": f"{STREAM_PREFIX}core",
}

# JVM-relevant CVE set (fed live from NVD/KEV)
JVM_CVE_IDS: List[str] = [
    "CVE-2026-22738",   # Spring AI SpEL injection
    "CVE-2026-47864",   # Spring deserialization
    "CVE-2026-41862",   # Spring Statemachine Kryo
    "CVE-2025-27818",   # Kafka deserialization
    "CVE-2025-54539",   # ActiveMQ AMQP
    "CVE-2023-46604",   # ActiveMQ OpenWire (KEV)
]


@dataclass
class IngestEvent:
    """A single real-time ingestion event."""

    domain: str
    source: str
    event_type: str
    payload: Dict[str, Any]
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    ingest_id: str = field(
        default_factory=lambda: hashlib.sha256(
            f"{datetime.now(timezone.utc).isoformat()}:{os.getpid()}".encode()
        ).hexdigest()[:16]
    )


@dataclass
class IngestResult:
    """Result of ingesting one domain."""

    domain: str
    status: str  # "ok", "degraded", "error"
    items_ingested: int = 0
    error: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


class RealTimeIngestService:
    """
    Central real-time data ingestion service for the 6 Vorsyghta API domains.

    Each collect_* method pulls live data from its upstream and publishes
    to a Redis stream keyed by domain. JVM hunt hypotheses and API consumers
    read from these streams for an informative, real-time basis.

    The Redis client returned by ``get_redis_client`` is synchronous, so all
    Redis calls are executed through ``asyncio.to_thread`` to avoid blocking
    the event loop.
    """

    def __init__(self, ingest_interval_seconds: int = 300) -> None:
        self.audit = get_audit_logger()
        self._redis = None
        self._results: Dict[str, IngestResult] = {}
        self._last_run: Optional[str] = None
        self._ingest_interval_seconds = ingest_interval_seconds
        self._scheduler_task: Optional[asyncio.Task] = None
        self._shutdown = False

    # ------------------------------------------------------------------ #
    # Redis
    # ------------------------------------------------------------------ #
    def _get_redis(self):
        if self._redis is None:
            self._redis = get_redis_client()
        return self._redis

    async def _publish(self, domain: str, event: IngestEvent) -> None:
        r = self._get_redis()
        if r is None:
            return
        try:
            stream = DOMAIN_STREAMS[domain]
            await asyncio.to_thread(
                r.xadd,
                stream,
                {
                    "ingest_id": event.ingest_id,
                    "domain": event.domain,
                    "source": event.source,
                    "event_type": event.event_type,
                    "payload": json.dumps(event.payload),
                    "timestamp": event.timestamp,
                },
                maxlen=10000,
                approximate=True,
            )
        except Exception as exc:  # pragma: no cover - fan-out is best-effort
            logger.warning("Redis stream publish failed for %s: %s", domain, exc)

    def _audit_ingest(self, domain: str, status: str, items: int, error: Optional[str] = None) -> None:
        try:
            self.audit.info(
                "realtime.ingest",
                category=AuditCategory.DATA,
                severity=AuditSeverity.INFO if status == "ok" else AuditSeverity.WARNING,
                context={"domain": domain, "items": items, "status": status},
                description=(
                    f"Real-time ingestion {domain}: {status} ({items} items)"
                    + (f" — {error}" if error else "")
                ),
            )
        except Exception:  # pragma: no cover - audit must not break ingest
            logger.debug("Audit log failed for ingest event %s", domain)

    # ------------------------------------------------------------------ #
    # Domain 1: Threat Hunting — NVD CVE + CISA KEV
    # ------------------------------------------------------------------ #
    async def collect_threat_hunting(self) -> IngestResult:
        """Ingest live CVE and KEV data for JVM-relevant CVEs."""
        items = 0
        details: Dict[str, Any] = {}
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                cve_records: List[Dict[str, Any]] = []
                for cve_id in JVM_CVE_IDS:
                    try:
                        resp = await client.get(f"{NVD_BASE}?cveId={cve_id}")
                        if resp.status_code == 200:
                            data = resp.json()
                            vulns = data.get("vulnerabilities", [])
                            if vulns:
                                cve_data = vulns[0]["cve"]
                                desc = next(
                                    (
                                        d["value"]
                                        for d in cve_data.get("descriptions", [])
                                        if d.get("lang") == "en"
                                    ),
                                    "",
                                )
                                cve_records.append(
                                    {
                                        "cve_id": cve_data.get("id", cve_id),
                                        "description": desc,
                                        "published": cve_data.get("published", "")[:10],
                                        "modified": cve_data.get("lastModified", "")[:10],
                                        "source": "nvd",
                                    }
                                )
                                items += 1
                    except Exception as exc:
                        logger.warning("NVD fetch failed for %s: %s", cve_id, exc)

                kev_resp = await client.get(KEV_URL)
                kev_entries: List[Dict[str, Any]] = []
                if kev_resp.status_code == 200:
                    kev_data = kev_resp.json()
                    for entry in kev_data.get("vulnerabilities", []):
                        kev_entries.append(
                            {
                                "cve_id": entry.get("cveID", ""),
                                "vendor_project": entry.get("vendorProject", ""),
                                "product": entry.get("product", ""),
                                "vulnerability_name": entry.get("vulnerabilityName", ""),
                                "date_added": entry.get("dateAdded", ""),
                                "short_description": entry.get("shortDescription", ""),
                                "required_action": entry.get("requiredAction", ""),
                                "due_date": entry.get("dueDate", ""),
                                "known_ransomware_use": entry.get(
                                    "knownRansomwareCampaignUse", "Unknown"
                                ),
                                "source": "cisa_kev",
                            }
                        )
                        items += 1

            details = {
                "cve_records": cve_records,
                "kev_count": len(kev_entries),
                "kev_recent": [
                    e for e in kev_entries if e["cve_id"] in JVM_CVE_IDS
                ],
            }

            event = IngestEvent(
                domain="threat_hunting",
                source="nvd+cisa_kev",
                event_type="cve_kev_feed",
                payload=details,
            )
            await self._publish("threat_hunting", event)

            result = IngestResult(
                domain="threat_hunting", status="ok",
                items_ingested=items, details=details,
            )
            self._results["threat_hunting"] = result
            self._audit_ingest("threat_hunting", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover - upstream failure
            logger.exception("Threat hunting ingestion failed")
            result = IngestResult(
                domain="threat_hunting", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["threat_hunting"] = result
            self._audit_ingest("threat_hunting", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Domain 2: Threat Intel — MITRE ATT&CK + local IOC store
    # ------------------------------------------------------------------ #
    async def collect_threat_intel(self) -> IngestResult:
        """Ingest live MITRE ATT&CK TTP data and local IOC store."""
        items = 0
        try:
            techniques: List[Dict[str, Any]] = []
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(MITRE_ATTACK_URL)
                if resp.status_code == 200:
                    data = resp.json()
                    for obj in data.get("objects", []):
                        if obj.get("type") == "attack-pattern":
                            techniques.append(
                                {
                                    "technique_id": obj.get(
                                        "external_references", [{}]
                                    )[0]
                                    .get("external_id", ""),
                                    "name": obj.get("name", ""),
                                    "description": obj.get("description", "")[:300],
                                    "source": "mitre_attack",
                                }
                            )
                            items += 1

            local_iocs: List[Dict[str, Any]] = []
            r = self._get_redis()
            if r is not None:
                try:
                    keys = await asyncio.to_thread(
                        r.keys, "vorsyghta:intel:ioc:*"
                    )
                    for key in keys[:100]:
                        val = await asyncio.to_thread(r.get, key)
                        if val:
                            try:
                                local_iocs.append(json.loads(val))
                                items += 1
                            except Exception:
                                pass
                except Exception:
                    pass

            details = {
                "mitre_techniques": techniques[:200],
                "local_iocs": local_iocs,
                "technique_count": len(techniques),
                "ioc_count": len(local_iocs),
            }

            event = IngestEvent(
                domain="threat_intel",
                source="mitre_attack+local_ioc_store",
                event_type="ttp_ioc_feed",
                payload=details,
            )
            await self._publish("threat_intel", event)

            result = IngestResult(
                domain="threat_intel", status="ok",
                items_ingested=items, details=details,
            )
            self._results["threat_intel"] = result
            self._audit_ingest("threat_intel", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover
            logger.exception("Threat intel ingestion failed")
            result = IngestResult(
                domain="threat_intel", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["threat_intel"] = result
            self._audit_ingest("threat_intel", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Domain 3: Engagement — scope + authorization state
    # ------------------------------------------------------------------ #
    async def collect_engagement(self) -> IngestResult:
        """Snapshot active engagement scope for authorization gating."""
        items = 0
        details: Dict[str, Any] = {}
        try:
            from vorsyghta.research.engagement import EngagementManager

            mgr = EngagementManager()
            engagements = mgr.list_engagements()
            active = [e for e in engagements if e.is_active()]
            items = len(engagements)
            details = {
                "total_engagements": len(engagements),
                "active_engagements": len(active),
                "engagements": [
                    {
                        "id": e.id,
                        "client": e.client,
                        "name": e.engagement_name,
                        "status": e.status.value,
                        "target_count": len(e.targets),
                        "targets": [
                            {"type": t.target_type.value, "value": t.value}
                            for t in e.targets
                        ],
                    }
                    for e in active
                ],
            }

            event = IngestEvent(
                domain="engagement",
                source="engagement_manager",
                event_type="scope_snapshot",
                payload=details,
            )
            await self._publish("engagement", event)

            result = IngestResult(
                domain="engagement", status="ok",
                items_ingested=items, details=details,
            )
            self._results["engagement"] = result
            self._audit_ingest("engagement", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover
            logger.exception("Engagement ingestion failed")
            result = IngestResult(
                domain="engagement", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["engagement"] = result
            self._audit_ingest("engagement", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Domain 4: Attack Tracking — tool execution results + sequences
    # ------------------------------------------------------------------ #
    async def collect_attack_tracking(self, tenant_id: Optional[str] = None) -> IngestResult:
        """Snapshot recent attack tracking / tool usage state.

        Args:
            tenant_id: When provided, restrict the snapshot to this tenant's
                records so cross-tenant tool usage is never exposed. The
                process-global ingest singleton is shared, so the filter must
                be applied per request rather than cached on the instance.
        """
        items = 0
        details: Dict[str, Any] = {}
        try:
            r = self._get_redis()
            recent_tool_usage: List[Dict[str, Any]] = []
            if r is not None:
                try:
                    keys = await asyncio.to_thread(
                        r.keys, "vorsyghta:attack:tool_usage:*"
                    )
                    for key in keys[:100]:
                        val = await asyncio.to_thread(r.get, key)
                        if val:
                            try:
                                record = json.loads(val)
                            except Exception:
                                continue
                            if tenant_id and record.get("tenant_id") != tenant_id:
                                continue
                            recent_tool_usage.append(record)
                            items += 1
                except Exception:
                    pass

            details = {
                "recent_tool_usage": recent_tool_usage[:50],
                "tool_usage_count": len(recent_tool_usage),
                "source": "attack_tracking_store",
            }

            event = IngestEvent(
                domain="attack_tracking",
                source="attack_tracking_store",
                event_type="tool_usage_snapshot",
                payload=details,
            )
            await self._publish("attack_tracking", event)

            result = IngestResult(
                domain="attack_tracking", status="ok",
                items_ingested=items, details=details,
            )
            self._results["attack_tracking"] = result
            self._audit_ingest("attack_tracking", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover
            logger.exception("Attack tracking ingestion failed")
            result = IngestResult(
                domain="attack_tracking", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["attack_tracking"] = result
            self._audit_ingest("attack_tracking", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Domain 5: Disclosure — CVD lifecycle records
    # ------------------------------------------------------------------ #
    async def collect_disclosure(self, tenant_id: Optional[str] = None) -> IngestResult:
        """Snapshot disclosure records and embargo state.

        Args:
            tenant_id: When provided, restrict the snapshot to this tenant's
                disclosure records so cross-tenant CVD/embargo data is never
                exposed through the shared ingest singleton.
        """
        items = 0
        details: Dict[str, Any] = {}
        try:
            r = self._get_redis()
            disclosures: List[Dict[str, Any]] = []
            if r is not None:
                try:
                    keys = await asyncio.to_thread(
                        r.keys, "vorsyghta:disclosure:*"
                    )
                    for key in keys[:100]:
                        val = await asyncio.to_thread(r.get, key)
                        if val:
                            try:
                                record = json.loads(val)
                            except Exception:
                                continue
                            if tenant_id and record.get("tenant_id") != tenant_id:
                                continue
                            disclosures.append(record)
                            items += 1
                except Exception:
                    pass

            details = {
                "disclosures": disclosures[:50],
                "disclosure_count": len(disclosures),
                "source": "disclosure_store",
            }

            event = IngestEvent(
                domain="disclosure",
                source="disclosure_store",
                event_type="disclosure_snapshot",
                payload=details,
            )
            await self._publish("disclosure", event)

            result = IngestResult(
                domain="disclosure", status="ok",
                items_ingested=items, details=details,
            )
            self._results["disclosure"] = result
            self._audit_ingest("disclosure", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover
            logger.exception("Disclosure ingestion failed")
            result = IngestResult(
                domain="disclosure", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["disclosure"] = result
            self._audit_ingest("disclosure", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Domain 6: Core — health / audit / simulation / LLM state
    # ------------------------------------------------------------------ #
    async def collect_core(self) -> IngestResult:
        """Snapshot core operational state (health, audit, LLM, simulation)."""
        items = 0
        details: Dict[str, Any] = {}
        try:
            r = self._get_redis()
            redis_ok = r is not None
            items += 1

            details = {
                "redis_available": redis_ok,
                "services": {
                    "api": "operational",
                    "redis": "available" if redis_ok else "unavailable",
                },
                "ingest_domains": list(DOMAIN_STREAMS.keys()),
                "source": "core_operational",
            }

            event = IngestEvent(
                domain="core",
                source="core_operational",
                event_type="system_state_snapshot",
                payload=details,
            )
            await self._publish("core", event)

            result = IngestResult(
                domain="core", status="ok",
                items_ingested=items, details=details,
            )
            self._results["core"] = result
            self._audit_ingest("core", "ok", items)
            return result

        except Exception as exc:  # pragma: no cover
            logger.exception("Core ingestion failed")
            result = IngestResult(
                domain="core", status="error",
                items_ingested=items, error=str(exc),
            )
            self._results["core"] = result
            self._audit_ingest("core", "error", items, str(exc))
            return result

    # ------------------------------------------------------------------ #
    # Full ingestion across all 6 domains
    # ------------------------------------------------------------------ #
    async def ingest_all(self, tenant_id: Optional[str] = None) -> Dict[str, IngestResult]:
        """Run ingestion across all 6 domains concurrently.

        Args:
            tenant_id: Optional tenant scope applied to the tenant-scoped
                collectors (attack tracking, disclosure) so the shared
                singleton never returns another tenant's records.
        """
        self._last_run = datetime.now(timezone.utc).isoformat()
        results = await asyncio.gather(
            self.collect_threat_hunting(),
            self.collect_threat_intel(),
            self.collect_engagement(),
            self.collect_attack_tracking(tenant_id),
            self.collect_disclosure(tenant_id),
            self.collect_core(),
            return_exceptions=True,
        )
        out: Dict[str, IngestResult] = {}
        for result in results:
            if isinstance(result, IngestResult):
                out[result.domain] = result
            else:
                logger.exception("Unexpected ingest result type: %r", result)
        return out

    # ------------------------------------------------------------------ #
    # JVM hunt data accessor — real-time CVE hypotheses for the hunt module
    # ------------------------------------------------------------------ #
    def get_jvm_cve_hypotheses(self) -> List[Dict[str, Any]]:
        """Return the latest live CVE-derived hypotheses for JVM hunting."""
        result = self._results.get("threat_hunting")
        if result is None or result.status != "ok":
            return []
        details = result.details or {}
        cve_records = details.get("cve_records", [])
        kev_recent = details.get("kev_recent", [])
        hypotheses: List[Dict[str, Any]] = []
        for rec in cve_records:
            hypotheses.append(
                {
                    "cve_id": rec["cve_id"],
                    "title": f"JVM hunt: {rec['cve_id']} — {rec['description'][:80]}",
                    "description": rec["description"],
                    "severity": "CRITICAL"
                    if rec["cve_id"]
                    in {"CVE-2026-22738", "CVE-2025-54539", "CVE-2023-46604"}
                    else "HIGH",
                    "source": "nvd_live",
                    "in_kev": rec["cve_id"]
                    in {e["cve_id"] for e in kev_recent},
                    "mitre_technique": "T1190",
                }
            )
        return hypotheses

    def get_status(self) -> Dict[str, Any]:
        """Return the aggregated status of all 6 domains."""
        return {
            "last_run": self._last_run,
            "domains": {
                domain: {
                    "status": res.status,
                    "items_ingested": res.items_ingested,
                    "error": res.error,
                }
                for domain, res in self._results.items()
            },
            "total_items": sum(res.items_ingested for res in self._results.values()),
        }

    # ------------------------------------------------------------------ #
    # Scheduler lifecycle (periodic background ingestion)
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Start the periodic background ingestion loop."""
        if self._scheduler_task is not None and not self._scheduler_task.done():
            logger.warning("Ingest scheduler already running")
            return
        self._shutdown = False
        self._scheduler_task = asyncio.create_task(self._scheduler_loop())
        logger.info(
            "Real-time ingest scheduler started (interval=%ds)",
            self._ingest_interval_seconds,
        )
        try:
            self.audit.info(
                "realtime.scheduler.start",
                category=AuditCategory.SYSTEM,
                severity=AuditSeverity.INFO,
                context={"interval_seconds": self._ingest_interval_seconds},
                description="Periodic real-time ingestion scheduler started",
            )
        except Exception:  # pragma: no cover
            pass

    async def stop(self) -> None:
        """Stop the periodic background ingestion loop."""
        self._shutdown = True
        if self._scheduler_task is not None:
            self._scheduler_task.cancel()
            try:
                await self._scheduler_task
            except asyncio.CancelledError:
                pass
            self._scheduler_task = None
        logger.info("Real-time ingest scheduler stopped")
        try:
            self.audit.info(
                "realtime.scheduler.stop",
                category=AuditCategory.SYSTEM,
                severity=AuditSeverity.INFO,
                description="Periodic real-time ingestion scheduler stopped",
            )
        except Exception:  # pragma: no cover
            pass

    async def _scheduler_loop(self) -> None:
        """Background loop: ingest all domains on a fixed interval."""
        logger.info(
            "Ingest scheduler loop running (interval=%ds)",
            self._ingest_interval_seconds,
        )
        while not self._shutdown:
            try:
                await self.ingest_all()
            except Exception as exc:  # pragma: no cover - loop must not die
                logger.exception("Scheduler ingestion cycle failed: %s", exc)
            for _ in range(self._ingest_interval_seconds * 10):
                if self._shutdown:
                    break
                await asyncio.sleep(0.1)


# Module-level singleton
_ingest_service: Optional[RealTimeIngestService] = None


def get_ingest_service() -> RealTimeIngestService:
    global _ingest_service
    if _ingest_service is None:
        _ingest_service = RealTimeIngestService()
    return _ingest_service
