"""
Real-Time Data Ingestion API Router.

Exposes live threat data across all 6 Vorsyghta API domains through REST:

    GET  /api/realtime/ingest                              — run ingestion across all 6 domains
    GET  /api/realtime/status                              — aggregated domain status
    GET  /api/realtime/{domain}                            — latest payload for a domain
    GET  /api/realtime/jvm-hypotheses                      — live CVE-derived JVM hunt hypotheses
    POST /api/realtime/jvm-hypotheses/ingest               — trigger JVM hunt ingestion + hypotheses

This is incorporated into the Vorsyghta harness (mounted in api/main.py), not a standalone feature.
Every ingestion event is audit-logged and fan-out to Redis streams per domain.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from vorsyghta.core.realtime_ingest import get_ingest_service, RealTimeIngestService
from vorsyghta.security.rbac import CurrentUser, get_current_user, require_analyst

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/realtime", tags=["Real-Time Data Ingestion"])


def _get_service() -> RealTimeIngestService:
    return get_ingest_service()


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #

class IngestResponse(Dict[str, Any]):
    pass


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #

@router.get("/ingest", response_model=Dict[str, Any])
async def ingest_all(
    current_user: CurrentUser = Depends(require_analyst),
    svc: RealTimeIngestService = Depends(_get_service),
):
    """Run real-time ingestion across all 6 API domains.

    Domains: threat_hunting, threat_intel, engagement, attack_tracking,
    disclosure, core.
    """
    results = await svc.ingest_all()
    return {
        "last_run": svc._last_run,
        "domains": {
            domain: {
                "status": res.status,
                "items_ingested": res.items_ingested,
                "error": res.error,
                "details": res.details,
            }
            for domain, res in results.items()
        },
        "total_items": sum(res.items_ingested for res in results.values()),
    }


@router.get("/status", response_model=Dict[str, Any])
async def ingest_status(
    current_user: CurrentUser = Depends(get_current_user),
    svc: RealTimeIngestService = Depends(_get_service),
):
    """Return the aggregated real-time ingestion status for all domains."""
    return svc.get_status()


@router.get("/{domain}", response_model=Dict[str, Any])
async def domain_payload(
    domain: str,
    current_user: CurrentUser = Depends(get_current_user),
    svc: RealTimeIngestService = Depends(_get_service),
):
    """Return the latest ingested payload for a single domain."""
    valid = {"threat_hunting", "threat_intel", "engagement",
             "attack_tracking", "disclosure", "core"}
    if domain not in valid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown domain '{domain}'. Valid: {sorted(valid)}",
        )
    result = svc._results.get(domain)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No data ingested yet for domain '{domain}'. Run /ingest first.",
        )
    return {
        "domain": result.domain,
        "status": result.status,
        "items_ingested": result.items_ingested,
        "error": result.error,
        "details": result.details,
    }


@router.get("/jvm-hypotheses", response_model=List[Dict[str, Any]])
async def jvm_hypotheses(
    current_user: CurrentUser = Depends(get_current_user),
    svc: RealTimeIngestService = Depends(_get_service),
):
    """Return live CVE-derived hunting hypotheses for JVM financial-engine targets.

    Fed from the live NVD + CISA KEV ingest (threat_hunting domain).
    """
    return svc.get_jvm_cve_hypotheses()


@router.post("/jvm-hypotheses/ingest", response_model=Dict[str, Any])
async def jvm_hypotheses_ingest(
    current_user: CurrentUser = Depends(require_analyst),
    svc: RealTimeIngestService = Depends(_get_service),
):
    """Trigger ingestion and return JVM hunt hypotheses in one call."""
    await svc.collect_threat_hunting()
    return {
        "hypotheses": svc.get_jvm_cve_hypotheses(),
        "count": len(svc.get_jvm_cve_hypotheses()),
        "source": "nvd_live+cisa_kev",
    }
