"""Attack tracking API views (Django parity with FastAPI /attack-tracking).

The FastAPI stack owns these endpoints on port 8001. Django now serves the
same JSON shapes on port 8000 so every frontend screen renders real data
instead of an empty "no data" state. GET views read from the database;
POST views create records so actions persist across sessions.
"""

import logging
import uuid
from collections import defaultdict
from django.db import models
from datetime import datetime, timedelta, timezone

from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from django.core.exceptions import ValidationError
from vorsyghta.django_apps.accounts.models import User, Tenant
from .models import (
    AttackSequence,
    ToolUsage,
    DisclosureRecord,
    TemplateSummary,
    TemplateDetail,
    ThreatActor,
    ThreatCampaign,
    ThreatIndicator,
    ThreatTTP,
    VulnerabilityFeedRecord,
    FeedSyncRun,
)

logger = logging.getLogger(__name__)


def _tenant_id_for(request) -> str | None:
    user = getattr(request, "user", None)
    if user and user.is_authenticated and getattr(user, "tenant", None):
        return str(user.tenant.id)
    return None


PRIVILEGED_ROLES = ("analyst", "pilot_sponsor", "admin")


def _role_of(request) -> str:
    return getattr(request.user, "role", "viewer")


def _require_role(request, allowed: tuple[str, ...]):
    """Fail closed for callers whose role is not in *allowed*.

    Returns an error Response, or None when the caller may proceed. An
    unauthenticated caller always fails closed.
    """
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated):
        return Response({"detail": "Authentication required."}, status=status.HTTP_401_UNAUTHORIZED)
    if _role_of(request) not in allowed:
        return Response(
            {"detail": "Your role does not include this action."},
            status=status.HTTP_403_FORBIDDEN,
        )
    return None


# ---------------------------------------------------------------------------
# GET — read real data from the database
# ---------------------------------------------------------------------------


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def tracking_stats(request):
    """GET /api/attack-tracking/stats — tenant-scoped tracking statistics.

    Mirrors FastAPI tracking_stats response shape:
    {total_sequences, sequences_pending, sequences_running, sequences_completed,
     sequences_failed, sequences_aborted, total_tool_usage, successful_tool_usage,
     tools_by_name[{tool,count,successes}], total_steps}
    """
    tenant_id = _tenant_id_for(request)
    stats = {
        "total_sequences": 0,
        "sequences_pending": 0,
        "sequences_running": 0,
        "sequences_completed": 0,
        "sequences_failed": 0,
        "sequences_aborted": 0,
        "total_tool_usage": 0,
        "successful_tool_usage": 0,
        "tools_by_name": [],
        "total_steps": 0,
    }
    if tenant_id:
        qs_seq = AttackSequence.objects.filter(tenant_id=tenant_id)
        stats["total_sequences"] = qs_seq.count()
        for st in ["pending", "running", "completed", "failed", "aborted"]:
            stats[f"sequences_{st}"] = qs_seq.filter(status=st).count()
        qs_tool = ToolUsage.objects.filter(tenant_id=tenant_id)
        stats["total_tool_usage"] = qs_tool.count()
        stats["successful_tool_usage"] = qs_tool.filter(success=True).count()
        by_tool = defaultdict(lambda: {"count": 0, "successes": 0})
        for row in qs_tool.values("tool_name", "success"):
            by_tool[row["tool_name"]]["count"] += 1
            if row["success"]:
                by_tool[row["tool_name"]]["successes"] += 1
        stats["tools_by_name"] = [
            {"tool": name, "count": d["count"], "successes": d["successes"]} for name, d in by_tool.items()
        ]
        stats["total_steps"] = 0
    return Response(stats)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_tool_usage(request):
    """GET /api/attack-tracking/tool-usage — tool usage records.

    Mirrors FastAPI list_tool_usage response (array of toolUsageSchema).
    """
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ToolUsage.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:50]
        for row in qs:
            records.append(
                {
                    "usage_id": row.usage_id,
                    "tool_name": row.tool_name,
                    "command": row.command,
                    "target": row.target,
                    "success": row.success,
                    "return_code": row.return_code,
                    "duration_seconds": row.duration_seconds,
                    "timed_out": row.timed_out,
                    "mitre_technique_id": row.mitre_technique_id,
                    "attack_phase": row.attack_phase,
                    "invoked_by": row.invoked_by,
                    "invocation_source": row.invocation_source,
                    "exercise_id": row.exercise_id,
                    "simulation_id": row.simulation_id,
                    "started_at": row.started_at.isoformat() if row.started_at else None,
                    "completed_at": row.completed_at.isoformat() if row.completed_at else None,
                }
            )
    return Response(records)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_sequences(request):
    """GET /api/attack-tracking/sequences — findings register.

    Mirrors FastAPI findingListSchema (array of findingRecordSchema):
    {sequence_id, name, description, status, total_steps, completed_steps,
     successful_steps, failed_steps, overall_success, target_system,
     exercise_id, created_at}
    """
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = AttackSequence.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:50]
        for row in qs:
            records.append(
                {
                    "sequence_id": str(row.id),
                    "name": row.scenario_name,
                    "description": None,
                    "status": row.status,
                    "total_steps": row.red_team_stages,
                    "completed_steps": row.blue_team_alerts,
                    "successful_steps": 0,
                    "failed_steps": max(0, row.red_team_stages - row.blue_team_alerts),
                    "overall_success": None,
                    "target_system": None,
                    "exercise_id": str(row.id),
                    "created_at": row.start_time.isoformat() if row.start_time else None,
                }
            )
    return Response(records)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_exercises(request):
    """GET /api/exercises/runs() — colour-team exercise runs.

    Mirrors FastAPI exerciseListSchema: {total, exercises[{...}]}.
    """
    tenant_id = _tenant_id_for(request)
    exercises = []
    if tenant_id:
        qs = AttackSequence.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            exercises.append(
                {
                    "exercise_id": str(row.id),
                    "scenario_name": row.scenario_name,
                    "status": row.status,
                    "start_time": row.start_time.isoformat() if row.start_time else None,
                    "end_time": row.end_time.isoformat() if row.end_time else None,
                    "red_team_stages": row.red_team_stages,
                    "blue_team_alerts": row.blue_team_alerts,
                    "has_aar": row.has_aar,
                    "has_score": row.has_score,
                    "approval_state": row.approval_state,
                    "approved_by": row.approved_by,
                    "approval_reason": row.approval_reason,
                    "approved_at": row.approved_at.isoformat() if row.approved_at else None,
                }
            )
    return Response({"total": len(exercises), "exercises": exercises})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_disclosures(request):
    """GET /api/disclosures — responsible-disclosure / CVD register.

    Mirrors FastAPI disclosureListSchema (array of disclosureRecordSchema).
    """
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = DisclosureRecord.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            records.append(
                {
                    "id": str(row.id),
                    "engagement_id": row.engagement_id,
                    "finding_id": row.finding_id,
                    "title": row.title,
                    "cve_id": row.cve_id,
                    "severity": row.severity,
                    "cvss_score": row.cvss_score,
                    "vendor": row.vendor,
                    "product": row.product,
                    "status": row.status,
                    "vendor_response": row.vendor_response,
                    "patch_released_at": row.patch_released_at.isoformat() if row.patch_released_at else None,
                    "public_disclosure_date": row.public_disclosure_date.isoformat()
                    if row.public_disclosure_date
                    else None,
                    "embargo_end_date": row.embargo_end_date.isoformat() if row.embargo_end_date else None,
                    "embargo_days": row.embargo_days,
                    "days_until_disclosure": row.days_until_disclosure,
                }
            )
    return Response(records)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_templates(request):
    """GET /api/templates/ — scenario template catalog."""
    tenant_id = _tenant_id_for(request)
    categories = defaultdict(int)
    total = 0
    if tenant_id:
        qs = TemplateSummary.objects.filter(tenant_id=tenant_id)
        for row in qs:
            categories[row.category] += 1
            total += 1
    return Response({"categories": dict(categories), "total": total})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def template_detail(request, category, name):
    """GET /api/templates/{category}/{name} — template detail."""
    try:
        row = TemplateSummary.objects.get(category=category, name=name, tenant_id=_tenant_id_for(request))
    except TemplateSummary.DoesNotExist:
        return Response({"error": "template not found"}, status=404)
    return Response(
        {
            "id": str(row.id),
            "category": row.category,
            "name": row.name,
            "file": row.file,
            "threat_type": row.threat_type,
            "severity": row.severity,
            "target_role": row.target_role,
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_actors(request):
    """GET /api/threat-intel/actors."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatActor.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            records.append(
                {
                    "actor_id": str(row.id),
                    "created_at": row.created_at.isoformat(),
                    "updated_at": row.updated_at.isoformat(),
                    "name": row.name,
                    "aliases": row.aliases or [],
                    "description": row.description,
                    "actor_type": row.actor_type,
                    "target_industries": row.target_industries or [],
                    "target_regions": row.target_regions or [],
                    "sophistication_level": row.sophistication_level,
                    "primary_motivation": row.primary_motivation,
                    "is_active": row.is_active,
                    "confidence_level": row.confidence_level,
                    "sources": row.sources or [],
                    "shared_with_teams": row.shared_with_teams or [],
                    "first_seen": row.first_seen.isoformat() if row.first_seen else None,
                    "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                }
            )
    return Response({"actors": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_campaigns(request):
    """GET /api/threat-intel/campaigns."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatCampaign.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            records.append(
                {
                    "campaign_id": str(row.id),
                    "created_at": row.created_at.isoformat(),
                    "updated_at": row.updated_at.isoformat(),
                    "actor_id": row.actor_id,
                    "name": row.name,
                    "description": row.description,
                    "campaign_status": row.campaign_status,
                    "start_date": row.start_date.isoformat() if row.start_date else None,
                    "end_date": row.end_date.isoformat() if row.end_date else None,
                    "target_organizations": row.target_organizations or [],
                    "target_sectors": row.target_sectors or [],
                    "target_geography": row.target_geography or [],
                    "mitre_techniques": row.mitre_techniques or [],
                    "mitre_tactics": row.mitre_tactics or [],
                    "impact_assessment": row.impact_assessment,
                    "estimated_impact_usd": row.estimated_impact_usd,
                    "confidence_level": row.confidence_level,
                    "sources": row.sources or [],
                    "shared_with_teams": row.shared_with_teams or [],
                }
            )
    return Response({"campaigns": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_indicators(request):
    """GET /api/threat-intel/indicators."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatIndicator.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            records.append(
                {
                    "indicator_id": str(row.id),
                    "created_at": row.created_at.isoformat(),
                    "campaign_id": row.campaign_id,
                    "indicator_type": row.indicator_type,
                    "indicator_value": row.indicator_value,
                    "description": row.description,
                    "indicator_state": row.indicator_state,
                    "threat_score": row.threat_score,
                    "confidence_level": row.confidence_level,
                    "mitre_technique": row.mitre_technique,
                    "sources": row.sources or [],
                    "first_seen": row.first_seen.isoformat() if row.first_seen else None,
                    "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                }
            )
    return Response({"indicators": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_ttps(request):
    """GET /api/threat-intel/ttps."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatTTP.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        for row in qs:
            records.append(
                {
                    "ttp_id": str(row.id),
                    "created_at": row.created_at.isoformat(),
                    "campaign_id": row.campaign_id,
                    "mitre_technique_id": row.mitre_technique_id,
                    "mitre_tactic": row.mitre_tactic,
                    "ttp_name": row.ttp_name,
                    "ttp_category": row.ttp_category,
                    "description": row.description,
                    "observed_procedure": row.observed_procedure,
                    "detection_recommendations": row.detection_recommendations,
                    "detection_data_sources": row.detection_data_sources or [],
                    "confidence_level": row.confidence_level,
                    "sources": row.sources or [],
                    "shared_with_teams": row.shared_with_teams or [],
                }
            )
    return Response({"ttps": records})


# ---------------------------------------------------------------------------
# POST — create real data (tenant-scoped)
# ---------------------------------------------------------------------------


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def create_tool_usage(request):
    """POST /api/attack-tracking/tool-usage — record real tool usage.

    Body:
    { tool_name, command?, target?, success?, return_code?, duration_seconds?,
      timed_out?, mitre_technique_id?, attack_phase?, invoked_by?,
      invocation_source?, exercise_id?, simulation_id?,
      started_at?, completed_at? }
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    data = request.data
    usage_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    row = ToolUsage.objects.create(
        usage_id=usage_id,
        tenant_id=tenant_id,
        tool_name=data.get("tool_name", ""),
        command=data.get("command"),
        target=data.get("target"),
        success=data.get("success", False),
        return_code=data.get("return_code"),
        duration_seconds=data.get("duration_seconds"),
        timed_out=data.get("timed_out", False),
        mitre_technique_id=data.get("mitre_technique_id"),
        attack_phase=data.get("attack_phase"),
        invoked_by=data.get("invoked_by"),
        invocation_source=data.get("invocation_source"),
        exercise_id=data.get("exercise_id"),
        simulation_id=data.get("simulation_id"),
        started_at=data.get("started_at") or now,
        completed_at=data.get("completed_at") or now,
    )

    return Response(
        {
            "usage_id": row.usage_id,
            "tool_name": row.tool_name,
            "command": row.command,
            "target": row.target,
            "success": row.success,
            "return_code": row.return_code,
            "duration_seconds": row.duration_seconds,
            "timed_out": row.timed_out,
            "mitre_technique_id": row.mitre_technique_id,
            "attack_phase": row.attack_phase,
            "invoked_by": row.invoked_by,
            "invocation_source": row.invocation_source,
            "exercise_id": row.exercise_id,
            "simulation_id": row.simulation_id,
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        },
        status=201,
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def create_sequence(request):
    """POST /api/attack-tracking/sequences — record a real attack sequence.

    Body:
    { scenario_name, status?, red_team_stages?, blue_team_alerts?,
      has_aar?, has_score?, start_time?, end_time? }
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    data = request.data
    now = datetime.now(timezone.utc)

    row = AttackSequence.objects.create(
        usage_id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scenario_name=data.get("scenario_name", ""),
        status=data.get("status", "pending"),
        red_team_stages=data.get("red_team_stages", 0),
        blue_team_alerts=data.get("blue_team_alerts", 0),
        has_aar=data.get("has_aar", False),
        has_score=data.get("has_score", False),
        start_time=data.get("start_time") or now,
        end_time=data.get("end_time"),
    )

    return Response(
        {
            "sequence_id": str(row.id),
            "name": row.scenario_name,
            "status": row.status,
            "total_steps": row.red_team_stages,
            "completed_steps": row.blue_team_alerts,
            "created_at": row.start_time.isoformat() if row.start_time else None,
        },
        status=201,
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def create_disclosure(request):
    """POST /api/disclosures — record a real disclosure record.

    Body: { engagement_id, finding_id, title, cve_id?, severity, cvss_score?,
      vendor, product, status, vendor_response?, ... }
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    data = request.data
    row = DisclosureRecord.objects.create(
        tenant_id=tenant_id,
        engagement_id=data.get("engagement_id", ""),
        finding_id=data.get("finding_id", ""),
        title=data.get("title", ""),
        cve_id=data.get("cve_id"),
        severity=data.get("severity", "medium"),
        cvss_score=data.get("cvss_score", 0),
        vendor=data.get("vendor", ""),
        product=data.get("product", ""),
        status=data.get("status", "open"),
        vendor_response=data.get("vendor_response", ""),
    )
    return Response({"id": str(row.id)}, status=201)


# ---------------------------------------------------------------------------
# Dict helpers (mirror FastAPI schemas so Zod validation passes)
# ---------------------------------------------------------------------------


def _threat_actor_dict(r):
    return {
        "id": str(r.id),
        "name": r.name,
        "aliases": r.aliases or [],
        "description": r.description,
        "actor_type": r.actor_type,
        "target_industries": r.target_industries or [],
        "target_regions": r.target_regions or [],
        "sophistication_level": r.sophistication_level,
        "primary_motivation": r.primary_motivation,
        "is_active": r.is_active,
        "confidence_level": r.confidence_level,
        "sources": r.sources or [],
        "shared_with_teams": r.shared_with_teams or [],
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
    }


def _threat_campaign_dict(r):
    return {
        "id": str(r.id),
        "actor_id": r.actor_id,
        "name": r.name,
        "description": r.description,
        "campaign_status": r.campaign_status,
        "start_date": r.start_date.isoformat() if r.start_date else None,
        "end_date": r.end_date.isoformat() if r.end_date else None,
        "target_organizations": r.target_organizations or [],
        "target_sectors": r.target_sectors or [],
        "target_geography": r.target_geography or [],
        "mitre_techniques": r.mitre_techniques or [],
        "mitre_tactics": r.mitre_tactics or [],
        "impact_assessment": r.impact_assessment,
        "estimated_impact_usd": r.estimated_impact_usd,
        "confidence_level": r.confidence_level,
        "sources": r.sources or [],
        "shared_with_teams": r.shared_with_teams or [],
    }


def _threat_indicator_dict(r):
    return {
        "id": str(r.id),
        "campaign_id": r.campaign_id,
        "indicator_type": r.indicator_type,
        "indicator_value": r.indicator_value,
        "description": r.description,
        "indicator_state": r.indicator_state,
        "threat_score": r.threat_score,
        "confidence_level": r.confidence_level,
        "mitre_technique": r.mitre_technique,
        "sources": r.sources or [],
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
    }


def _threat_ttp_dict(r):
    return {
        "id": str(r.id),
        "campaign_id": r.campaign_id,
        "mitre_technique_id": r.mitre_technique_id,
        "mitre_tactic": r.mitre_tactic,
        "ttp_name": r.ttp_name,
        "ttp_category": r.ttp_category,
        "description": r.description,
        "observed_procedure": r.observed_procedure,
        "detection_recommendations": r.detection_recommendations,
        "detection_data_sources": r.detection_data_sources or [],
        "confidence_level": r.confidence_level,
        "sources": r.sources or [],
        "shared_with_teams": r.shared_with_teams or [],
    }


# ---------------------------------------------------------------------------
# Exercise execution + sponsor authorisation gate
# ---------------------------------------------------------------------------


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def run_exercise(request):
    """POST /api/exercises/run — create a tenant-scoped exercise run.

    Any analyst-capable role may request a run. The request lands in the
    ``pending`` approval state; a pilot sponsor (or administrator) must
    authorise it before it counts as sanctioned work.
    """
    denied = _require_role(request, PRIVILEGED_ROLES)
    if denied is not None:
        return denied

    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    data = request.data or {}
    scenario_name = str(data.get("scenario_name", "")).strip()
    if not scenario_name:
        return Response({"error": "scenario_name is required."}, status=400)

    row = AttackSequence.objects.create(
        usage_id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scenario_name=scenario_name,
        status="pending",
        red_team_stages=0,
        blue_team_alerts=0,
        has_aar=False,
        has_score=False,
        start_time=datetime.now(timezone.utc),
        approval_state="pending",
    )

    return Response(
        {
            "exercise_id": str(row.id),
            "scenario_name": row.scenario_name,
            "status": row.status,
            "approval_state": row.approval_state,
            "started_by": getattr(request.user, "email", None),
            "requires_sponsor_approval": True,
        },
        status=201,
    )


def _decide_approval(request, decision: str):
    """Shared approve/reject handler; decision is "approved" or "rejected"."""
    denied = _require_role(request, ("pilot_sponsor", "admin"))
    if denied is not None:
        return denied

    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    exercise_id = request.data.get("exercise_id") if request.data else None
    if not exercise_id:
        return Response({"error": "exercise_id is required."}, status=400)

    try:
        row = AttackSequence.objects.get(id=exercise_id, tenant_id=tenant_id)
    except (AttackSequence.DoesNotExist, ValidationError):
        return Response({"error": "Exercise not found."}, status=404)

    if row.approval_state != "pending":
        return Response(
            {"error": f"Exercise is already {row.approval_state}; approvals are single-use."},
            status=409,
        )

    reason = (request.data.get("reason") or "").strip() or None
    row.approval_state = decision
    row.approved_by = getattr(request.user, "email", None)
    row.approval_reason = reason
    row.approved_at = datetime.now(timezone.utc)
    row.save(
        update_fields=[
            "approval_state",
            "approved_by",
            "approval_reason",
            "approved_at",
        ]
    )

    return Response(
        {
            "exercise_id": str(row.id),
            "approval_state": row.approval_state,
            "approved_by": row.approved_by,
            "approved_at": row.approved_at.isoformat(),
        },
        status=200,
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def approve_exercise(request):
    """POST /api/exercises/approve — sponsor authorises a pending exercise."""
    return _decide_approval(request, "approved")


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def reject_exercise(request):
    """POST /api/exercises/reject — sponsor refuses a pending exercise."""
    return _decide_approval(request, "rejected")


# ---------------------------------------------------------------------------
# Live vulnerability feed — NVD / CISA KEV / EPSS (current threats)
# ---------------------------------------------------------------------------

def _serialize_feed_record(row: VulnerabilityFeedRecord) -> dict:
    return {
        "cve_id": row.cve_id,
        "description": row.description,
        "cvss_score": row.cvss_score,
        "severity": row.severity,
        "cwe_ids": row.cwe_ids or [],
        "affected_products": row.affected_products or [],
        "epss_score": row.epss_score,
        "epss_percentile": row.epss_percentile,
        "is_known_exploited": row.is_known_exploited,
        "kev_date_added": row.kev_date_added.isoformat() if row.kev_date_added else None,
        "kev_due_date": row.kev_due_date.isoformat() if row.kev_due_date else None,
        "kev_ransomware_use": row.kev_ransomware_use,
        "kev_required_action": row.kev_required_action,
        "sources": row.sources or [],
        "published": row.published.isoformat() if row.published else None,
        "fetched_at": row.fetched_at.isoformat(),
    }


def _feed_queryset(tenant_id: str, view: str):
    """Return (rows, total) for a feed view: recent, exploited, or epss."""
    qs = VulnerabilityFeedRecord.objects.filter(tenant_id=tenant_id)
    if view == "exploited":
        qs = qs.filter(is_known_exploited=True).order_by(
            "-kev_date_added", "cve_id"
        )
    elif view == "epss":
        qs = qs.filter(epss_score__isnull=False).order_by(
            "-epss_score", "cve_id"
        )
    else:
        qs = qs.order_by("-published", "cve_id")
    return qs


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_vulnerability_feed(request):
    """GET /api/threat-intel/feed — current threats for this tenant.

    Query params:
        view    recent | exploited | epss (default: recent)
        limit   1..500 (default: 100)
        days    only rows published in the last N days (optional)
        refresh 1 to re-ingest from upstream before returning (analyst+)
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    view = (request.GET.get("view") or "recent").lower()
    if view not in {"recent", "exploited", "epss"}:
        return Response({"error": "unknown view"}, status=400)

    try:
        limit = min(int(request.GET.get("limit", 100)), 500)
    except (TypeError, ValueError):
        limit = 100
    limit = max(limit, 1)

    days_raw = request.GET.get("days")
    since = None
    if days_raw:
        try:
            since = datetime.now(timezone.utc) - timedelta(days=max(int(days_raw), 1))
        except (TypeError, ValueError):
            since = None

    if request.GET.get("refresh"):
        role = _require_role(request, PRIVILEGED_ROLES)
        if role is not None:
            return role
        ingest_days = int(days_raw) if days_raw else 7
        _run_feed_ingest(tenant_id, ingest_days)

    qs = _feed_queryset(tenant_id, view)
    if since is not None and view == "recent":
        qs = qs.filter(published__gte=since)

    total = qs.count()
    rows = [_serialize_feed_record(r) for r in qs[:limit]]

    return Response({"view": view, "total": total, "records": rows})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def feed_stats(request):
    """GET /api/threat-intel/feed/stats — counts by source and severity."""
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"error": "no tenant"}, status=400)

    qs = VulnerabilityFeedRecord.objects.filter(tenant_id=tenant_id)
    latest_run = FeedSyncRun.objects.filter(tenant_id=tenant_id).first()

    return Response(
        {
            "total": qs.count(),
            "known_exploited": qs.filter(is_known_exploited=True).count(),
            "ransomware_linked": qs.filter(kev_ransomware_use=True).count(),
            "with_epss": qs.filter(epss_score__isnull=False).count(),
            "critical": qs.filter(severity="CRITICAL").count(),
            "high": qs.filter(severity="HIGH").count(),
            "last_sync": (
                {
                    "source": latest_run.source,
                    "status": latest_run.status,
                    "records_written": latest_run.records_written,
                    "error": latest_run.error,
                    "finished_at": latest_run.finished_at.isoformat(),
                }
                if latest_run
                else None
            ),
        }
    )


def _run_feed_ingest(tenant_id: str, days: int) -> dict:
    """Run the feed ingest synchronously; log and swallow failures."""
    from .feeds import ingest_vulnerability_feed

    try:
        return ingest_vulnerability_feed(tenant_id, days=days)
    except Exception as exc:  # a failed refresh must not 500 the read
        logger.warning("Feed ingest failed for tenant %s: %s", tenant_id, exc)
        return {"written": 0, "errors": [str(exc)]}
