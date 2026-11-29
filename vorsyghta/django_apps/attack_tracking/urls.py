from django.urls import path

from .views import (
    list_disclosures,
    list_exercises,
    list_sequences,
    list_threat_actors,
    list_threat_campaigns,
    list_threat_indicators,
    list_threat_ttps,
    list_tool_usage,
    list_templates,
    template_detail,
    tracking_stats,
)

urlpatterns = [
    # Attack tracking (FastAPI parity)
    path("attack-tracking/stats", tracking_stats, name="tracking-stats"),
    path("attack-tracking/tool-usage", list_tool_usage, name="tool-usage-list"),
    path("attack-tracking/sequences", list_sequences, name="sequence-list"),
    # Exercise console
    path("exercises/runs", list_exercises, name="exercise-list"),
    # Disclosure / CVD register
    path("disclosures", list_disclosures, name="disclosure-list"),
    # Scenario templates
    path("templates/", list_templates, name="template-catalog"),
    path("templates/<str:category>/<str:name>/", template_detail, name="template-detail"),
    # Threat intelligence
    path("threat-intel/actors", list_threat_actors, name="threat-actors"),
    path("threat-intel/campaigns", list_threat_campaigns, name="threat-campaigns"),
    path("threat-intel/indicators", list_threat_indicators, name="threat-indicators"),
    path("threat-intel/ttps", list_threat_ttps, name="threat-ttps"),
]
