"""Unit tests for the onboarding API router.

These exercise the router's actual contract: the four typed request models
(``OnboardingProfileIn``, ``OnboardingUseCasesIn``, ``OnboardingEnvironmentsIn``,
``OnboardingReviewIn``), the response model, and route discovery. The handlers
persist through a database session, so request handling is asserted at the
routing and validation layer rather than against a live database.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from vorsyghta.api.main import app
from vorsyghta.api.routers.onboarding import (
    OnboardingEnvironmentsIn,
    OnboardingOut,
    OnboardingProfileIn,
    OnboardingReviewIn,
    OnboardingUseCasesIn,
    router,
)

client = TestClient(app)


def _route_paths() -> set[str]:
    return {getattr(route, "path", "") for route in router.routes}


def test_router_exposes_the_four_onboarding_steps():
    paths = _route_paths()
    for step in ("/profile", "/use-cases", "/environments", "/review"):
        assert f"/onboarding{step}" in paths


def test_router_is_mounted_under_the_api_prefix():
    app_paths = {getattr(route, "path", "") for route in app.routes}
    for step in ("/profile", "/use-cases", "/environments", "/review"):
        assert f"/api/onboarding{step}" in app_paths


def test_profile_accepts_a_valid_payload():
    model = OnboardingProfileIn(
        industry="Fintech",
        company_size="51-200",
        regions="EU",
        security_maturity="defined",
        compliance_frameworks=["gdpr"],
    )
    assert model.industry == "Fintech"
    assert model.compliance_frameworks == ["gdpr"]


def test_profile_rejects_an_unknown_company_size_band():
    with pytest.raises(ValidationError):
        OnboardingProfileIn(
            industry="Fintech",
            company_size="201-500",
            regions="EU",
            security_maturity="defined",
        )


def test_profile_rejects_a_too_short_industry():
    with pytest.raises(ValidationError):
        OnboardingProfileIn(
            industry="F",
            company_size="51-200",
            regions="EU",
            security_maturity="defined",
        )


def test_use_cases_requires_at_least_one_capability():
    with pytest.raises(ValidationError):
        OnboardingUseCasesIn(capabilities=[], success_criteria="Anything")


def test_use_cases_rejects_an_overlong_success_criteria():
    with pytest.raises(ValidationError):
        OnboardingUseCasesIn(capabilities=["hunting"], success_criteria="x" * 601)


def test_environments_defaults_to_sanctioned_targets_only():
    model = OnboardingEnvironmentsIn()
    assert model.sanctioned_targets_only is True
    assert model.adapter_categories == []


def test_review_defaults_both_acceptances_to_true():
    model = OnboardingReviewIn()
    assert model.terms_accepted is True
    assert model.acceptable_use_accepted is True


def test_response_model_shape():
    out = OnboardingOut(id="onboarding-profile-abc")
    assert out.id == "onboarding-profile-abc"
    assert out.message == "Saved."


@pytest.mark.asyncio
async def test_every_step_rejects_an_incomplete_request():
    """Steps with required fields reject an empty body at the validation layer.

    ``/environments`` and ``/review`` have defaults for every field (empty list
    and ``True``), so an empty body is a valid submission — those must never
    500, they are accepted as a fully-defaulted record.
    """
    # httpx ASGI transport, not sync TestClient: TestClient drives and then
    # closes its own event loop while ASGI middleware tasks are still pending,
    # which surfaces as "Future attached to a different loop" against the
    # pooled asyncpg engine.
    import httpx

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        for step in ("/profile", "/use-cases"):
            resp = await ac.post(f"/api/onboarding{step}", json={})
            assert resp.status_code == 422, f"{step} should reject an empty body"

        for step in ("/environments", "/review"):
            resp = await ac.post(f"/api/onboarding{step}", json={})
            # Every field defaults, so the payload is always valid — never a 500
            # or a 422. The response is 201 when the DB has a user to attribute
            # the record to, and 401 (fail-closed on identity) when it does not.
            assert resp.status_code in (201, 401), f"{step} must not reject valid data"
