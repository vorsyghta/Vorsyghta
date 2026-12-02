"""URL configuration for the Vorsyghta Django app (milestone 1)."""

from django.contrib import admin
from django.urls import include, path
from django.conf import settings
from django.views.decorators.csrf import csrf_exempt
from rest_framework_simplejwt.views import TokenRefreshView, TokenVerifyView

from vorsyghta.django_apps.accounts.views import RegisterView, VerifyEmailView, CompleteOnboardingView, OnboardingView, RequestResetView, ResetPasswordView, CustomTokenObtainPairView, MeView, UpdateRoleView
from vorsyghta.django_apps.api_health.views import HealthView, ReadinessView


# Auth endpoints use stateless JWT Bearer tokens, not Django session cookies,
# so CSRFViewMiddleware has nothing to protect. csrf_exempt keeps the separate
# Next.js origin (localhost:3000) working without a CSRF cookie round-trip.
_CSRF_EXEMPT_AUTH = csrf_exempt

urlpatterns = [
    path(settings.ADMIN_URL + "/", admin.site.urls),
    path("health/", HealthView.as_view(), name="health"),
    path("ready/", ReadinessView.as_view(), name="ready"),
    path("auth/token/", _CSRF_EXEMPT_AUTH(CustomTokenObtainPairView.as_view()), name="token_obtain_pair"),
    path("auth/token/refresh/", _CSRF_EXEMPT_AUTH(TokenRefreshView.as_view()), name="token_refresh"),
    path("auth/token/verify/", _CSRF_EXEMPT_AUTH(TokenVerifyView.as_view()), name="token_verify"),
    path("auth/me/", MeView.as_view(), name="auth_me"),
    path("auth/register/", _CSRF_EXEMPT_AUTH(RegisterView.as_view()), name="auth_register"),
    path("auth/verify-email/", _CSRF_EXEMPT_AUTH(VerifyEmailView.as_view()), name="auth_verify_email"),
    path("auth/complete-onboarding/", CompleteOnboardingView.as_view(), name="auth_complete_onboarding"),
    path("auth/onboarding/", OnboardingView.as_view(), name="auth_onboarding"),
    path("auth/update-role/", UpdateRoleView.as_view(), name="auth_update_role"),
    path("auth/request-reset/", _CSRF_EXEMPT_AUTH(RequestResetView.as_view()), name="auth_request_reset"),
    path("auth/reset-password/", _CSRF_EXEMPT_AUTH(ResetPasswordView.as_view()), name="auth_reset_password"),



    path("api/billing/", include("vorsyghta.django_apps.billing.urls")),
    path("api/integrations/", include("vorsyghta.django_apps.integrations.urls")),
    path("api/", include("vorsyghta.django_apps.attack_tracking.urls")),
    path("api/knowledge/", include("vorsyghta.django_apps.knowledge.urls")),
    path("api/realtime/", include("vorsyghta.django_apps.realtime.urls")),
    path("teams/", include("vorsyghta.django_apps.teams.urls")),
    path("audit/", include("vorsyghta.django_apps.audit.urls")),
]
