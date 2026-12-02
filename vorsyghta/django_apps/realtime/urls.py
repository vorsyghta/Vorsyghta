"""URL routes for the real-time ingestion API (parity with FastAPI)."""

from django.urls import path, re_path

from .views import (
    RealtimeDomainView,
    RealtimeIngestView,
    RealtimeJvmHypothesesIngestView,
    RealtimeJvmHypothesesView,
    RealtimeStatusView,
)

urlpatterns = [
    path("ingest", RealtimeIngestView.as_view(), name="realtime-ingest"),
    path("status", RealtimeStatusView.as_view(), name="realtime-status"),
    # Static jvm-hypotheses routes must precede the <domain> capture, otherwise
    # "jvm-hypotheses" would be parsed as a domain name and 404.
    path(
        "jvm-hypotheses/ingest",
        RealtimeJvmHypothesesIngestView.as_view(),
        name="realtime-jvm-ingest",
    ),
    path(
        "jvm-hypotheses",
        RealtimeJvmHypothesesView.as_view(),
        name="realtime-jvm-hypotheses",
    ),
    re_path(
        r"^(?P<domain>[a-z_]+)$",
        RealtimeDomainView.as_view(),
        name="realtime-domain",
    ),
]