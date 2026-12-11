import uuid

from django.db import models


class AttackSequence(models.Model):
    """Mirrors FastAPI AttackSequenceRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    usage_id = models.CharField(max_length=255, unique=True, db_index=True)
    tenant_id = models.UUIDField(db_index=True)
    scenario_name = models.CharField(max_length=255)
    status = models.CharField(max_length=40)
    red_team_stages = models.PositiveIntegerField(default=0)
    blue_team_alerts = models.PositiveIntegerField(default=0)
    has_aar = models.BooleanField(default=False)
    has_score = models.BooleanField(default=False)
    start_time = models.DateTimeField(null=True, blank=True)
    end_time = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Sponsor authorisation gate. Values: pending, approved, rejected.
    approval_state = models.CharField(max_length=16, default="pending", db_index=True)
    approved_by = models.CharField(max_length=255, null=True, blank=True)
    approval_reason = models.TextField(null=True, blank=True)
    approved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "attack_sequences"
        ordering = ["-created_at"]


class ToolUsage(models.Model):
    """Mirrors FastAPI ToolUsageRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    usage_id = models.CharField(max_length=255, unique=True, db_index=True)
    tenant_id = models.UUIDField(db_index=True)
    tool_name = models.CharField(max_length=200, db_index=True)
    command = models.TextField(null=True, blank=True)
    target = models.CharField(max_length=512, null=True, blank=True)
    success = models.BooleanField(default=False)
    return_code = models.IntegerField(null=True, blank=True)
    duration_seconds = models.FloatField(null=True, blank=True)
    timed_out = models.BooleanField(default=False)
    mitre_technique_id = models.CharField(max_length=100, null=True, blank=True)
    attack_phase = models.CharField(max_length=100, null=True, blank=True)
    invoked_by = models.CharField(max_length=200, null=True, blank=True)
    invocation_source = models.CharField(max_length=200, null=True, blank=True)
    exercise_id = models.CharField(max_length=512, null=True, blank=True)
    simulation_id = models.CharField(max_length=512, null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "tool_usage"
        ordering = ["-created_at"]


class DisclosureRecord(models.Model):
    """Mirrors FastAPI disclosureRecordSchema; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    engagement_id = models.CharField(max_length=64)
    finding_id = models.CharField(max_length=64)
    title = models.CharField(max_length=512)
    cve_id = models.CharField(max_length=32, null=True, blank=True)
    severity = models.CharField(max_length=16)
    cvss_score = models.FloatField(default=0)
    vendor = models.CharField(max_length=256)
    product = models.CharField(max_length=256)
    status = models.CharField(max_length=64)
    vendor_response = models.CharField(max_length=64, blank=True, default="")
    patch_released_at = models.DateTimeField(null=True, blank=True)
    public_disclosure_date = models.DateTimeField(null=True, blank=True)
    embargo_end_date = models.DateTimeField(null=True, blank=True)
    embargo_days = models.PositiveIntegerField(default=0)
    days_until_disclosure = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "disclosure_records"
        ordering = ["-created_at"]


class TemplateSummary(models.Model):
    """Mirrors FastAPI templateSummarySchema; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    category = models.CharField(max_length=64)
    name = models.CharField(max_length=256)
    file = models.CharField(max_length=256)
    threat_type = models.CharField(max_length=256, null=True, blank=True)
    severity = models.CharField(max_length=16, null=True, blank=True)
    target_role = models.CharField(max_length=256, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "template_summaries"
        ordering = ["category", "name"]
        unique_together = [("tenant_id", "category", "name")]


class TemplateDetail(models.Model):
    """Mirrors FastAPI templateDetailSchema; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    category = models.CharField(max_length=64)
    file = models.CharField(max_length=256)
    content = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "template_details"
        unique_together = [("tenant_id", "category", "file")]


class ThreatActor(models.Model):
    """Mirrors FastAPI ThreatActorRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    name = models.CharField(max_length=512)
    aliases = models.JSONField(default=list, blank=True)
    description = models.TextField(null=True, blank=True)
    actor_type = models.CharField(max_length=512)
    target_industries = models.JSONField(default=list, blank=True)
    target_regions = models.JSONField(default=list, blank=True)
    sophistication_level = models.IntegerField(null=True, blank=True)
    primary_motivation = models.TextField(null=True, blank=True)
    is_active = models.BooleanField(default=True)
    confidence_level = models.CharField(max_length=512)
    sources = models.JSONField(default=list, blank=True)
    shared_with_teams = models.JSONField(default=list, blank=True)
    first_seen = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "threat_actors"
        ordering = ["-created_at"]


class ThreatCampaign(models.Model):
    """Mirrors FastAPI CampaignRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    actor_id = models.CharField(max_length=512)
    name = models.CharField(max_length=512)
    description = models.TextField(null=True, blank=True)
    campaign_status = models.CharField(max_length=512)
    start_date = models.DateTimeField(null=True, blank=True)
    end_date = models.DateTimeField(null=True, blank=True)
    target_organizations = models.JSONField(default=list, blank=True)
    target_sectors = models.JSONField(default=list, blank=True)
    target_geography = models.JSONField(default=list, blank=True)
    mitre_techniques = models.JSONField(default=list, blank=True)
    mitre_tactics = models.JSONField(default=list, blank=True)
    impact_assessment = models.TextField(null=True, blank=True)
    estimated_impact_usd = models.FloatField(null=True, blank=True)
    confidence_level = models.CharField(max_length=512)
    sources = models.JSONField(default=list, blank=True)
    shared_with_teams = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "threat_campaigns"
        ordering = ["-created_at"]


class ThreatIndicator(models.Model):
    """Mirrors FastAPI IndicatorRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    campaign_id = models.CharField(max_length=512)
    indicator_type = models.CharField(max_length=512)
    indicator_value = models.CharField(max_length=2048)
    description = models.TextField(null=True, blank=True)
    indicator_state = models.CharField(max_length=512)
    threat_score = models.IntegerField(null=True, blank=True)
    confidence_level = models.CharField(max_length=512)
    mitre_technique = models.TextField(null=True, blank=True)
    sources = models.JSONField(default=list, blank=True)
    first_seen = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "threat_indicators"
        ordering = ["-created_at"]


class ThreatTTP(models.Model):
    """Mirrors FastAPI TTPRecord; tenant-scoped, read-only surface."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    campaign_id = models.CharField(max_length=512)
    mitre_technique_id = models.TextField(null=True, blank=True)
    mitre_tactic = models.CharField(max_length=512, null=True, blank=True)
    ttp_name = models.CharField(max_length=512)
    ttp_category = models.CharField(max_length=512)
    description = models.TextField(null=True, blank=True)
    observed_procedure = models.TextField(null=True, blank=True)
    detection_recommendations = models.TextField(null=True, blank=True)
    detection_data_sources = models.JSONField(default=list, blank=True)
    confidence_level = models.CharField(max_length=512)
    sources = models.JSONField(default=list, blank=True)
    shared_with_teams = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "threat_ttps"
        ordering = ["-created_at"]


class VulnerabilityFeedRecord(models.Model):
    """A single CVE from NVD, optionally enriched with KEV and EPSS.

    One row per CVE per tenant; the feed ingester upserts on
    ``(tenant_id, cve_id)``. ``sources`` records which upstream feeds
    contributed, so operators can see provenance.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    cve_id = models.CharField(max_length=32, db_index=True)
    description = models.TextField(null=True, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    severity = models.CharField(max_length=16, null=True, blank=True)
    published = models.DateTimeField(null=True, blank=True, db_index=True)
    modified = models.DateTimeField(null=True, blank=True)
    cwe_ids = models.JSONField(default=list, blank=True)
    affected_products = models.JSONField(default=list, blank=True)
    references = models.JSONField(default=list, blank=True)
    # EPSS (api.first.org) — exploit probability, 0..1, and its percentile.
    epss_score = models.FloatField(null=True, blank=True, db_index=True)
    epss_percentile = models.FloatField(null=True, blank=True)
    # CISA KEV membership — actively exploited in the wild.
    is_known_exploited = models.BooleanField(default=False, db_index=True)
    kev_date_added = models.DateField(null=True, blank=True)
    kev_due_date = models.DateField(null=True, blank=True)
    kev_ransomware_use = models.BooleanField(default=False)
    kev_required_action = models.TextField(null=True, blank=True)
    sources = models.JSONField(default=list, blank=True)
    fetched_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "vulnerability_feed_records"
        ordering = ["-published"]
        constraints = [
            models.UniqueConstraint(
                fields=["tenant_id", "cve_id"],
                name="uniq_vuln_feed_tenant_cve",
            )
        ]


class FeedSyncRun(models.Model):
    """An audit row per feed ingest run — proves data is real, never simulated."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    source = models.CharField(max_length=32, db_index=True)
    status = models.CharField(max_length=16, default="success")
    records_seen = models.PositiveIntegerField(default=0)
    records_written = models.PositiveIntegerField(default=0)
    error = models.TextField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(default=0)
    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "feed_sync_runs"
        ordering = ["-finished_at"]
