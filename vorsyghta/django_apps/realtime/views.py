"""Real-time data ingestion endpoints (parity with FastAPI /api/realtime/*).

Ports `vorsyghta/api/routers/realtime.py` verbatim in contract:

- GET  /api/realtime/ingest                   analyst role, runs all 6 domains
- GET  /api/realtime/status                   authenticated, aggregated status
- GET  /api/realtime/{domain}                 authenticated, single-domain payload
- GET  /api/realtime/jvm-hypotheses           authenticated, live CVE hypotheses
- POST /api/realtime/jvm-hypotheses/ingest    analyst role, ingest + hypotheses

Auth is stateless JWT (`JWTAuthentication`), so no CSRF cookie round-trip.
Response shapes match the Zod schemas in `frontend/src/lib/api/schemas.ts`
(`ingestAllResponseSchema`, `domainPayloadSchema`, `jvmHypothesisSchema`).
"""

from __future__ import annotations

import logging
from typing import Optional

from rest_framework.response import Response
from rest_framework import status
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated
from rest_framework_simplejwt.authentication import JWTAuthentication

from vorsyghta.core.realtime_ingest import get_ingest_service, DOMAIN_STREAMS

logger = logging.getLogger(__name__)

# Roles permitted to trigger ingestion. Mirrors the FastAPI `require_analyst`
# gate: analyst and above. `pilot_sponsor` is accepted by the FastAPI RBAC
# hierarchy but absent from the Django User.ROLES tuple, so it is listed here
# defensively to keep behaviour aligned if that role is added later.
_INGEST_ROLES = frozenset({"analyst", "admin", "pilot_sponsor"})

_VALID_DOMAINS = frozenset(DOMAIN_STREAMS.keys())

# Domains whose upstream store holds per-tenant records. These must never be
# served from the shared ingest cache without re-scoping to the caller.
_TENANT_SCOPED_DOMAINS = frozenset({"attack_tracking", "disclosure"})


class _IsAnalyst:
    """Permission helper: analyst or higher may trigger ingestion."""

    def has_permission(self, request, view) -> bool:
        user = getattr(request, "user", None)
        if user is None or not getattr(user, "is_authenticated", False):
            return False
        return getattr(user, "role", "viewer") in _INGEST_ROLES


_IsAnalystPermission = _IsAnalyst


def _service():
    """Resolve the module-level ingest singleton.

    Kept as a function so tests can patch `get_ingest_service`.
    """
    return get_ingest_service()


class RealtimeIngestView(APIView):
    """POST/GET /api/realtime/ingest — run ingestion across all 6 domains."""

    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated, _IsAnalystPermission]

    def get(self, request):
        return self._run(request)

    def post(self, request):
        return self._run(request)

    def _run(self, request):
        svc = _service()
        tenant_id = self._caller_tenant_id(request)
        # The ingest service is asyncio-native (httpx + asyncio.gather), so it
        # needs an event loop. DRF serves this view in a sync thread, so spin
        # up a dedicated loop rather than assuming one exists.
        import asyncio

        results = asyncio.run(svc.ingest_all(tenant_id))
        return Response(
            {
                "last_run": svc._last_run,
                "tenant_id": tenant_id,
                "domains": {
                    domain: {
                        "status": res.status,
                        "items_ingested": res.items_ingested,
                        "error": res.error,
                    }
                    for domain, res in results.items()
                },
                "total_items": sum(res.items_ingested for res in results.values()),
            },
            status=status.HTTP_200_OK,
        )

    @staticmethod
    def _caller_tenant_id(request) -> Optional[str]:
        """Resolve the caller's tenant so tenant-scoped domains are filtered.

        ``User.tenant`` is an FK to Tenant whose PK is a UUID; ``tenant_id``
        is the business identifier. Prefer the business identifier when set so
        it matches the field stored on ingested records, falling back to the
        UUID primary key.
        """
        user = getattr(request, "user", None)
        tenant = getattr(user, "tenant", None) if user is not None else None
        if tenant is None:
            return None
        return getattr(tenant, "tenant_id", None) or str(getattr(tenant, "pk", "") or "") or None


class RealtimeStatusView(APIView):
    """GET /api/realtime/status — aggregated ingestion status."""

    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(_service().get_status(), status=status.HTTP_200_OK)


class RealtimeDomainView(APIView):
    """GET /api/realtime/{domain} — latest ingested payload for one domain."""

    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    @staticmethod
    def _caller_tenant_id(request) -> Optional[str]:
        user = getattr(request, "user", None)
        tenant = getattr(user, "tenant", None) if user is not None else None
        if tenant is None:
            return None
        return getattr(tenant, "tenant_id", None) or str(getattr(tenant, "pk", "") or "") or None

    def _recollect(self, domain: str, tenant_id: Optional[str]):
        """Re-collect a tenant-scoped domain for this caller.

        The service caches per-domain results in a process-global dict, so a
        cached entry may have been produced by another tenant's ingest. Refreshing
        here means the response only ever contains the caller's own records.
        """
        import asyncio

        svc = _service()
        collector = {
            "attack_tracking": svc.collect_attack_tracking,
            "disclosure": svc.collect_disclosure,
        }[domain]
        return asyncio.run(collector(tenant_id))

    def get(self, request, domain: str):
        if domain not in _VALID_DOMAINS:
            return Response(
                {
                    "detail": f"Unknown domain '{domain}'. Valid: {sorted(_VALID_DOMAINS)}"
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        tenant_id = self._caller_tenant_id(request)

        # The service caches per-domain results in a process-global dict, so a
        # cached entry may have been produced by a different tenant's ingest.
        # Tenant-scoped domains are therefore re-collected for this caller
        # rather than served from the shared cache.
        if domain in _TENANT_SCOPED_DOMAINS:
            result = self._recollect(domain, tenant_id)
        else:
            result = _service()._results.get(domain)

        if result is None:
            return Response(
                {
                    "detail": (
                        f"No data ingested yet for domain '{domain}'. "
                        f"Run /api/realtime/ingest first."
                    )
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        return Response(
            {
                "domain": result.domain,
                "status": result.status,
                "items_ingested": result.items_ingested,
                "error": result.error,
                "details": result.details,
                "tenant_id": tenant_id,
            },
            status=status.HTTP_200_OK,
        )


class RealtimeJvmHypothesesView(APIView):
    """GET /api/realtime/jvm-hypotheses — live CVE-derived hunt hypotheses."""

    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(
            _service().get_jvm_cve_hypotheses(), status=status.HTTP_200_OK
        )


class RealtimeJvmHypothesesIngestView(APIView):
    """POST /api/realtime/jvm-hypotheses/ingest — ingest and return hypotheses."""

    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated, _IsAnalystPermission]

    def post(self, request):
        svc = _service()
        import asyncio

        asyncio.run(svc.collect_threat_hunting())
        hypotheses = svc.get_jvm_cve_hypotheses()
        return Response(
            {
                "hypotheses": hypotheses,
                "count": len(hypotheses),
                "source": "nvd_live+cisa_kev",
            },
            status=status.HTTP_200_OK,
        )