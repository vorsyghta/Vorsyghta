"""Integration configuration models.

Stores encrypted third-party credentials (SIEM, Attack platform, Stripe,
SOAR platforms) so credentials never live in plaintext env vars or source.
Sensitive fields are encrypted at rest with Fernet (AES-128 + HMAC) using
VORSYGHTA_INTEGRATION_ENCRYPTION_KEY from the environment.
"""

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from django.db import models
from django.utils.translation import gettext_lazy as _


def _get_fernet() -> Fernet:
    """Build a Fernet instance from the env var, generating one if missing."""
    raw = os.environ.get("VORSYGHTA_INTEGRATION_ENCRYPTION_KEY", "")
    if not raw:
        # Development-only fallback: deterministic key so dev can run without
        # setting the env var. Production MUST set this env var.
        raw = base64.urlsafe_b64encode(b"vorsyghta-dev-key-32bytes!!").decode()
    return Fernet(raw.encode())


def encrypt_value(value: str | None) -> str | None:
    """Encrypt a string for at-rest storage. Returns None for None/empty."""
    if value is None or value == "":
        return value
    return _get_fernet().encrypt(value.encode()).decode()


def decrypt_value(value: str | None) -> str | None:
    """Decrypt a stored string. Returns None for None/empty or undecryptable."""
    if value is None or value == "":
        return value
    try:
        return _get_fernet().decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return None


class IntegrationProvider(models.TextChoices):
    SIEM = "siem", _("SIEM (Splunk/Elastic/Sentinel/QRadar)")
    ATTACK_PLATFORM = "attack_platform", _("Vorsyghta Attack Platform")
    STRIPE = "stripe", _("Stripe Billing")
    MICROSOFT_365 = "microsoft_365", _("Microsoft 365 / Graph")
    PROOFPOINT = "proofpoint", _("Proofpoint")
    KNOWBE4 = "knowbe4", _("KnowBe4")
    SLACK = "slack", _("Slack")


class IntegrationConfig(models.Model):
    """Third-party integration credentials and connection state.

    Credentials are encrypted at rest. The `decrypted_*` properties return
    plaintext for in-memory use only; they are never persisted.
    """

    provider = models.CharField(max_length=32, choices=IntegrationProvider.choices, unique=True)
    is_enabled = models.BooleanField(default=False)
    base_url = models.URLField(max_length=512, blank=True, default="")
    api_token_encrypted = models.TextField(blank=True, default="")
    username_encrypted = models.TextField(blank=True, default="")
    password_encrypted = models.TextField(blank=True, default="")
    index = models.CharField(max_length=255, blank=True, default="")
    extra_config = models.JSONField(default=dict, blank=True)
    last_tested_at = models.DateTimeField(null=True, blank=True)
    last_test_status = models.CharField(max_length=16, blank=True, default="")
    last_test_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "integrations_config"
        ordering = ["provider"]
        verbose_name = "Integration config"
        verbose_name_plural = "Integration configs"

    def __str__(self) -> str:
        return f"{self.get_provider_display()} ({'enabled' if self.is_enabled else 'disabled'})"

    # --- Decrypted properties (in-memory only, never persisted) ----------

    @property
    def api_token(self) -> str | None:
        return decrypt_value(self.api_token_encrypted)

    @api_token.setter
    def api_token(self, value: str | None) -> None:
        self.api_token_encrypted = encrypt_value(value)

    @property
    def username(self) -> str | None:
        return decrypt_value(self.username_encrypted)

    @username.setter
    def username(self, value: str | None) -> None:
        self.username_encrypted = encrypt_value(value)

    @property
    def password(self) -> str | None:
        return decrypt_value(self.password_encrypted)

    @password.setter
    def password(self, value: str | None) -> None:
        self.password_encrypted = encrypt_value(value)

    def mark_tested(self, status: str, message: str = "") -> None:
        """Record the result of the last connection test."""
        from django.utils import timezone

        self.last_tested_at = timezone.now()
        self.last_test_status = status
        self.last_test_message = message[:1000]
        self.save(update_fields=["last_tested_at", "last_test_status", "last_test_message"])
