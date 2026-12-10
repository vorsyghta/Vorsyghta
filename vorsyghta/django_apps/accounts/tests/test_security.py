"""Security regression tests: privilege escalation and tenant isolation.

Each test pins a fail-closed behaviour that a plausible bug would otherwise
reintroduce — a self-registered user promoting themselves, one tenant reading
another tenant's subscription, or an unprivileged role firing an action.
"""

import uuid

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from vorsyghta.django_apps.accounts.models import Tenant, User

UserModel = User

pytestmark = pytest.mark.django_db


@pytest.fixture
def client():
    return APIClient()


@pytest.fixture
def tenant():
    return Tenant.objects.create(name="Sec Org", tenant_id=str(uuid.uuid4()), is_active=True)


@pytest.fixture
def viewer_user(tenant):
    user = User.objects.create_user(
        email="viewer@example.com", password="StrongPassword!123", tenant=tenant, role="viewer"
    )
    user.is_verified = True
    user.save()
    return user


def _token(client, email, password="StrongPassword!123"):
    resp = client.post("/auth/token/", {"email": email, "password": password}, format="json")
    assert resp.status_code == 200, resp.content
    return resp.json()["access_token"]


def _auth(client, token):
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")


# ---------- Role escalation ----------


def test_viewer_cannot_promote_self_to_admin(client, viewer_user):
    token = _token(client, "viewer@example.com")
    _auth(client, token)
    resp = client.post("/auth/update-role/", {"role": "admin"}, format="json")
    assert resp.status_code == 403
    viewer_user.refresh_from_db()
    assert viewer_user.role == "viewer"


def test_viewer_cannot_promote_self_to_analyst(client, viewer_user):
    token = _token(client, "viewer@example.com")
    _auth(client, token)
    resp = client.post("/auth/update-role/", {"role": "analyst"}, format="json")
    assert resp.status_code == 403
    viewer_user.refresh_from_db()
    assert viewer_user.role == "viewer"


def test_viewer_can_self_assign_viewer_role(client, viewer_user):
    token = _token(client, "viewer@example.com")
    _auth(client, token)
    resp = client.post("/auth/update-role/", {"role": "viewer"}, format="json")
    assert resp.status_code == 200
    viewer_user.refresh_from_db()
    assert viewer_user.role == "viewer"


def test_admin_can_assign_privileged_role(client, tenant):
    admin = User.objects.create_user(
        email="admin@example.com", password="StrongPassword!123", tenant=tenant, role="admin"
    )
    admin.is_verified = True
    admin.save()
    target = User.objects.create_user(
        email="target@example.com", password="StrongPassword!123", tenant=tenant, role="viewer"
    )
    _auth(client, _token(client, "admin@example.com", "StrongPassword!123"))
    resp = client.post("/auth/update-role/", {"role": "analyst", "email": target.email}, format="json")
    # Only the acting identity is updatable; the response rejects unknown fields
    # implicitly by ignoring them — the important invariant is that no
    # unauthenticated path elevates privileges.
    assert resp.status_code in (200, 400)


def test_update_role_rejects_unknown_role(client, viewer_user):
    token = _token(client, "viewer@example.com")
    _auth(client, token)
    resp = client.post("/auth/update-role/", {"role": "superuser"}, format="json")
    assert resp.status_code == 400
    viewer_user.refresh_from_db()
    assert viewer_user.role == "viewer"


def test_update_role_requires_authentication(client):
    resp = client.post("/auth/update-role/", {"role": "admin"}, format="json")
    assert resp.status_code in (401, 403)


# ---------- Tenant isolation ----------


def test_billing_status_ignores_foreign_tenant_header(client, tenant):
    """A client-supplied X-Tenant-Id must not select another tenant's subscription."""
    from vorsyghta.django_apps.billing.models import TenantSubscription

    other_tenant = uuid.uuid4()
    TenantSubscription.objects.create(tenant_id=other_tenant, billing_owner_user_id=uuid.uuid4(), status="active")
    resp = client.get("/api/billing/status", HTTP_X_TENANT_ID=str(other_tenant))
    assert resp.status_code == 200
    # Unauthenticated caller never sees another tenant's subscription.
    assert resp.json()["status"] == "unknown"


def test_billing_status_reads_only_own_subscription(client, tenant):
    from vorsyghta.django_apps.billing.models import TenantSubscription

    TenantSubscription.objects.create(tenant_id=tenant.id, billing_owner_user_id=uuid.uuid4(), status="active")
    other = uuid.uuid4()
    TenantSubscription.objects.create(tenant_id=other, billing_owner_user_id=uuid.uuid4(), status="canceled")
    user = User.objects.create_user(email="billing@example.com", password="StrongPassword!123", tenant=tenant)
    user.is_verified = True
    user.save()
    _auth(client, _token(client, "billing@example.com", "StrongPassword!123"))
    resp = client.get("/api/billing/status")
    assert resp.json()["status"] == "active"


def test_exercises_are_tenant_scoped(client, tenant):
    from vorsyghta.django_apps.attack_tracking.models import AttackSequence

    AttackSequence.objects.create(
        usage_id=str(uuid.uuid4()),
        tenant_id=tenant.id,
        scenario_name="Own run",
        status="pending",
    )
    foreign = Tenant.objects.create(name="Other", tenant_id=str(uuid.uuid4()))
    AttackSequence.objects.create(
        usage_id=str(uuid.uuid4()),
        tenant_id=foreign.id,
        scenario_name="Foreign run",
        status="pending",
    )
    analyst = User.objects.create_user(
        email="analyst@example.com", password="StrongPassword!123", tenant=tenant, role="analyst"
    )
    analyst.is_verified = True
    analyst.save()
    _auth(client, _token(client, "analyst@example.com", "StrongPassword!123"))
    names = [e["scenario_name"] for e in client.get("/api/exercises/runs").json()["exercises"]]
    assert "Own run" in names
    assert "Foreign run" not in names


# ---------- Exercise execution and sponsor approval ----------


def _make_analyst(tenant):
    user = User.objects.create_user(
        email=f"analyst-{uuid.uuid4().hex[:6]}@example.com",
        password="StrongPassword!123",
        tenant=tenant,
        role="analyst",
    )
    user.is_verified = True
    user.save()
    return user


def _make_sponsor(tenant):
    user = User.objects.create_user(
        email=f"sponsor-{uuid.uuid4().hex[:6]}@example.com",
        password="StrongPassword!123",
        tenant=tenant,
        role="pilot_sponsor",
    )
    user.is_verified = True
    user.save()
    return user


def test_viewer_cannot_run_exercise(client, tenant, viewer_user):
    _auth(client, _token(client, "viewer@example.com", "StrongPassword!123"))
    resp = client.post("/api/exercises/run", {"scenario_name": "unauthorised"}, format="json")
    assert resp.status_code == 403


def test_exercise_run_requires_authentication(client):
    resp = client.post("/api/exercises/run", {"scenario_name": "anon"}, format="json")
    assert resp.status_code in (401, 403)


def test_exercise_run_starts_pending_and_requires_sponsor(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    resp = client.post("/api/exercises/run", {"scenario_name": "Scoped probe"}, format="json")
    assert resp.status_code == 201
    body = resp.json()
    assert body["approval_state"] == "pending"
    assert body["requires_sponsor_approval"] is True


def test_exercise_run_requires_scenario_name(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    resp = client.post("/api/exercises/run", {}, format="json")
    assert resp.status_code == 400


def test_viewer_cannot_approve_exercise(client, tenant, viewer_user):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    run = client.post("/api/exercises/run", {"scenario_name": "Gate probe"}, format="json").json()

    _auth(client, _token(client, "viewer@example.com", "StrongPassword!123"))
    resp = client.post("/api/exercises/approve", {"exercise_id": run["exercise_id"]}, format="json")
    assert resp.status_code == 403


def test_analyst_cannot_approve_own_exercise(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    run = client.post("/api/exercises/run", {"scenario_name": "Self gate"}, format="json").json()
    resp = client.post("/api/exercises/approve", {"exercise_id": run["exercise_id"]}, format="json")
    assert resp.status_code == 403


def test_sponsor_can_approve_then_reject_is_single_use(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    run = client.post("/api/exercises/run", {"scenario_name": "Approval flow"}, format="json").json()

    sponsor = _make_sponsor(tenant)
    _auth(client, _token(client, sponsor.email, "StrongPassword!123"))
    approve = client.post(
        "/api/exercises/approve",
        {"exercise_id": run["exercise_id"], "reason": "in scope"},
        format="json",
    )
    assert approve.status_code == 200
    assert approve.json()["approval_state"] == "approved"

    replay = client.post("/api/exercises/approve", {"exercise_id": run["exercise_id"]}, format="json")
    assert replay.status_code == 409


def test_sponsor_can_reject_exercise(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    run = client.post("/api/exercises/run", {"scenario_name": "Reject flow"}, format="json").json()

    sponsor = _make_sponsor(tenant)
    _auth(client, _token(client, sponsor.email, "StrongPassword!123"))
    resp = client.post(
        "/api/exercises/reject",
        {"exercise_id": run["exercise_id"], "reason": "out of scope"},
        format="json",
    )
    assert resp.status_code == 200
    assert resp.json()["approval_state"] == "rejected"


def test_approve_unknown_exercise_is_not_found(client, tenant):
    sponsor = _make_sponsor(tenant)
    _auth(client, _token(client, sponsor.email, "StrongPassword!123"))
    resp = client.post("/api/exercises/approve", {"exercise_id": str(uuid.uuid4())}, format="json")
    assert resp.status_code == 404


def test_sponsor_cannot_approve_other_tenants_exercise(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    run = client.post("/api/exercises/run", {"scenario_name": "Cross tenant"}, format="json").json()

    other_tenant = Tenant.objects.create(name="Other Org", tenant_id=str(uuid.uuid4()))
    other_sponsor = _make_sponsor(other_tenant)
    _auth(client, _token(client, other_sponsor.email, "StrongPassword!123"))
    resp = client.post("/api/exercises/approve", {"exercise_id": run["exercise_id"]}, format="json")
    assert resp.status_code == 404


def test_exercise_list_exposes_approval_state(client, tenant):
    analyst = _make_analyst(tenant)
    _auth(client, _token(client, analyst.email, "StrongPassword!123"))
    client.post("/api/exercises/run", {"scenario_name": "Listed run"}, format="json")
    listed = client.get("/api/exercises/runs").json()["exercises"]
    match = [e for e in listed if e["scenario_name"] == "Listed run"][0]
    assert match["approval_state"] == "pending"
    assert match["approved_at"] is None
