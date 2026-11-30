"""Attack tracking API views (Django parity with FastAPI /attack-tracking).

The FastAPI stack owns these endpoints on port 8001. Django now serves the
same JSON shapes on port 8000 so every frontend screen renders an empty
"no data" state instead of a 404. All views are read-only: no execution
controls are exposed on the dashboard (read-only foundation).
"""

from collections import defaultdict
from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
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
)


def _tenant_id_for(request) -> str | None:
    user = getattr(request, "user", None)
    if user and user.is_authenticated and getattr(user, "tenant", None):
        return str(user.tenant.id)
    return None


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
            {"tool": name, "count": d["count"], "successes": d["successes"]}
            for name, d in by_tool.items()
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
                    "public_disclosure_date": row.public_disclosure_date.isoformat() if row.public_disclosure_date else None,
                    "embargo_end_date": row.embargo_end_date.isoformat() if row.embargo_end_date else None,
                    "embargo_days": row.embargo_days,
                    "days_until_disclosure": row.days_until_disclosure,
                }
            )
    return Response(records)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_templates(request):
    """GET /api/templates/ — scenario template catalog.

    Mirrors FastAPI templateCatalogSchema: {categories: {category: [...]}, total}.
    """
    tenant_id = _tenant_id_for(request)
    categories = defaultdict(list)
    total = 0
    if tenant_id:
        qs = TemplateSummary.objects.filter(tenant_id=tenant_id)
        for row in qs:
            categories[row.category].append(
                {
                    "category": row.category,
                    "name": row.name,
                    "file": row.file,
                    "threat_type": row.threat_type,
                    "severity": row.severity,
                    "target_role": row.target_role,
                }
            )
            total += 1
    return Response({"categories": dict(categories), "total": total})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def template_detail(request, category, name):
    """GET /api/templates/{category}/{name} — template detail.

    Mirrors FastAPI templateDetailSchema.
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"detail": "No tenant associated with this user."}, status=404)
    try:
        row = TemplateSummary.objects.get(tenant_id=tenant_id, category=category, name=name)
    except TemplateSummary.DoesNotExist:
        return Response({"detail": "Template not found."}, status=404)
    return Response(
        {
            "category": row.category,
            "file": row.file,
            "content": row.content or {},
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
        records = [_threat_actor_dict(r) for r in qs]
    return Response({"actors": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_campaigns(request):
    """GET /api/threat-intel/campaigns."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatCampaign.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        records = [_threat_campaign_dict(r) for r in qs]
    return Response({"campaigns": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_indicators(request):
    """GET /api/threat-intel/indicators."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatIndicator.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        records = [_threat_indicator_dict(r) for r in qs]
    return Response({"indicators": records})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_threat_ttps(request):
    """GET /api/threat-intel/ttps."""
    tenant_id = _tenant_id_for(request)
    records = []
    if tenant_id:
        qs = ThreatTTP.objects.filter(tenant_id=tenant_id).order_by("-created_at")[:200]
        records = [_threat_ttp_dict(r) for r in qs]
    return Response({"ttps": records})


# ---------------------------------------------------------------------------
# Dict helpers (mirror FastAPI schemas so Zod validation passes)
# ---------------------------------------------------------------------------

def _threat_actor_dict(r):
    return {
        "actor_id": str(r.id),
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
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


def _threat_campaign_dict(r):
    return {
        "campaign_id": str(r.id),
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
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


def _threat_indicator_dict(r):
    return {
        "indicator_id": str(r.id),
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
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def _threat_ttp_dict(r):
    return {
        "ttp_id": str(r.id),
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
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }
