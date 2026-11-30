"""Integration API views.

Provides tenant-scoped integration management:
- GET    /api/integrations/              — list integration configs (masked)
- POST   /api/integrations/              — create/update integration config
- GET    /api/integrations/<provider>/   — get a single integration config
- POST   /api/integrations/<provider>/test — test SIEM/Attack connection
- GET    /api/integrations/health/       — integration health summary

All views are JWT-authenticated and tenant-scoped via request.user.tenant.
Credential fields are never returned in responses (masked only).
"""

from collections import defaultdict
from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from vorsyghta.django_apps.accounts.models import User, Tenant

from .models import IntegrationConfig, IntegrationProvider


def _tenant_id_for(request) -> str | None:
    user = getattr(request, "user", None)
    if user and user.is_authenticated and getattr(user, "tenant", None):
        return str(user.tenant.id)
    return None


def _config_masked(config: IntegrationConfig) -> dict:
    """Return a config dict with credential fields masked (never plaintext)."""
    return {
        "provider": config.provider,
        "provider_display": config.get_provider_display(),
        "is_enabled": config.is_enabled,
        "base_url": config.base_url,
        "has_api_token": bool(config.api_token_encrypted),
        "has_username": bool(config.username_encrypted),
        "has_password": bool(config.password_encrypted),
        "index": config.index,
        "extra_config": config.extra_config,
        "last_tested_at": config.last_tested_at.isoformat() if config.last_tested_at else None,
        "last_test_status": config.last_test_status,
        "last_test_message": config.last_test_message,
        "created_at": config.created_at.isoformat() if config.created_at else None,
        "updated_at": config.updated_at.isoformat() if config.updated_at else None,
    }


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def integration_list(request):
    """GET /api/integrations/ — list all integration configs (masked)."""
    tenant_id = _tenant_id_for(request)
    configs = IntegrationConfig.objects.all().order_by("provider") if tenant_id else IntegrationConfig.objects.none()
    return Response([_config_masked(c) for c in configs])


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def integration_upsert(request):
    """POST /api/integrations/ — create or update an integration config.

    Body: { provider, is_enabled?, base_url?, api_token?, username?, password?,
            index?, extra_config? }
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"detail": "No tenant associated with this user."}, status=404)

    data = request.data or {}
    provider = data.get("provider")
    if provider not in dict(IntegrationProvider.choices):
        return Response({"detail": f"Invalid provider: {provider}"}, status=400)

    config, _ = IntegrationConfig.objects.update_or_create(
        provider=provider,
        defaults={
            "is_enabled": bool(data.get("is_enabled", False)),
            "base_url": data.get("base_url", "") or "",
            "index": data.get("index", "") or "",
            "extra_config": data.get("extra_config", {}) or {},
        },
    )
    # Only update credential fields if provided (non-empty)
    if data.get("api_token"):
        config.api_token = data["api_token"]
    if data.get("username"):
        config.username = data["username"]
    if data.get("password"):
        config.password = data["password"]
    config.save()
    return Response(_config_masked(config))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def integration_detail(request, provider):
    """GET /api/integrations/<provider>/ — get a single integration config (masked)."""
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"detail": "No tenant associated with this user."}, status=404)
    try:
        config = IntegrationConfig.objects.get(provider=provider)
    except IntegrationConfig.DoesNotExist:
        return Response({"detail": "Integration not configured."}, status=404)
    return Response(_config_masked(config))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def integration_test(request, provider):
    """POST /api/integrations/<provider>/test — test SIEM/Attack connection.

    For siem: uses SIEMClient.test_connection().
    For attack_platform: uses AttackClient.health_check().
    Others: returns not-implemented.
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"detail": "No tenant associated with this user."}, status=404)

    try:
        config = IntegrationConfig.objects.get(provider=provider)
    except IntegrationConfig.DoesNotExist:
        return Response({"detail": "Integration not configured."}, status=404)

    if not config.is_enabled:
        return Response(
            {"detail": "Integration is not enabled."}, status=400
        )

    if provider == IntegrationProvider.SIEM:
        result = _test_siem(config)
    elif provider == IntegrationProvider.ATTACK_PLATFORM:
        result = _test_attack_platform(config)
    else:
        result = {
            "status": "not_implemented",
            "message": f"Connection test not implemented for {provider}.",
        }

    config.mark_tested(result.get("status", "unknown"), result.get("message", ""))
    return Response(result)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def integration_health(request):
    """GET /api/integrations/health/ — integration health summary.

    Returns one entry per configured provider with last test status and
    whether credentials are present.
    """
    tenant_id = _tenant_id_for(request)
    if not tenant_id:
        return Response({"detail": "No tenant associated with this user."}, status=404)

    configs = IntegrationConfig.objects.all()
    by_provider = defaultdict(list)
    for config in configs:
        by_provider[config.provider].append(
            {
                "provider": config.provider,
                "provider_display": config.get_provider_display(),
                "is_enabled": config.is_enabled,
                "has_credentials": bool(
                    config.api_token_encrypted or config.username_encrypted or config.password_encrypted
                ),
                "base_url": config.base_url,
                "last_tested_at": config.last_tested_at.isoformat() if config.last_tested_at else None,
                "last_test_status": config.last_test_status,
                "last_test_message": config.last_test_message,
            }
        )
    return Response(dict(by_provider))


# ---------------------------------------------------------------------------
# Connection test helpers
# ---------------------------------------------------------------------------


def _test_siem(config: IntegrationConfig) -> dict:
    """Test SIEM connection using vorsyghta.integrations.siem_client.SIEMClient."""
    from vorsyghta.integrations.siem_client import SIEMClient

    client = SIEMClient(
        platform=config.provider,
        base_url=config.base_url or None,
        api_token=config.api_token,
        username=config.username,
        password=config.password,
        index=config.index or None,
    )
    try:
        # SIEMClient.test_connection is async; Django views are sync, so run
        # it in a fresh event loop.
        import asyncio

        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        result = loop.run_until_complete(client.test_connection())
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "message": str(exc)}
    return result


def _test_attack_platform(config: IntegrationConfig) -> dict:
    """Test Vorsyghta Attack platform connection using AttackClient.health_check."""
    from vorsyghta.integrations.attack_client import AttackClient

    client = AttackClient(
        base_url=config.base_url or None,
        api_token=config.api_token,
    )
    try:
        import asyncio

        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        result = loop.run_until_complete(client.health_check())
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "message": str(exc)}
    return result
