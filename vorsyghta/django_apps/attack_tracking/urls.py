from django.urls import path

from .views import (
    approve_exercise,
    create_disclosure,
    create_sequence,
    create_tool_usage,
    feed_stats,
    list_disclosures,
    list_exercises,
    list_sequences,
    list_threat_actors,
    list_threat_campaigns,
    list_threat_indicators,
    list_threat_ttps,
    list_tool_usage,
    list_templates,
    list_vulnerability_feed,
    reject_exercise,
    run_exercise,
    template_detail,
    tracking_stats,
)

urlpatterns = [
    # Attack tracking (FastAPI parity) — reads real stored data
    path("attack-tracking/stats", tracking_stats, name="tracking-stats"),
    path("attack-tracking/tool-usage", list_tool_usage, name="tool-usage-list"),
    path("attack-tracking/tool-usage/create", create_tool_usage, name="tool-usage-create"),
    path("attack-tracking/sequences", list_sequences, name="sequence-list"),
    path("attack-tracking/sequences/create", create_sequence, name="sequence-create"),
    # Exercise console
    path("exercises/runs", list_exercises, name="exercise-list"),
    path("exercises/run", run_exercise, name="exercise-run"),
    path("exercises/approve", approve_exercise, name="exercise-approve"),
    path("exercises/reject", reject_exercise, name="exercise-reject"),
    # Disclosure / CVD register
    path("disclosures", list_disclosures, name="disclosure-list"),
    path("disclosures/create", create_disclosure, name="disclosure-create"),
    # Scenario templates
    path("templates/", list_templates, name="template-catalog"),
    path("templates/<str:category>/<str:name>/", template_detail, name="template-detail"),
    # Threat intelligence
    path("threat-intel/actors", list_threat_actors, name="threat-actors"),
    path("threat-intel/campaigns", list_threat_campaigns, name="threat-campaigns"),
    path("threat-intel/indicators", list_threat_indicators, name="threat-indicators"),
    path("threat-intel/ttps", list_threat_ttps, name="threat-ttps"),
    # Live vulnerability feed — NVD / CISA KEV / EPSS
    path("threat-intel/feed", list_vulnerability_feed, name="vulnerability-feed"),
    path("threat-intel/feed/stats", feed_stats, name="feed-stats"),
]
