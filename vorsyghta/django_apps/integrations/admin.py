from django.contrib import admin

from .models import IntegrationConfig, IntegrationProvider


@admin.register(IntegrationConfig)
class IntegrationConfigAdmin(admin.ModelAdmin):
    list_display = ("provider", "is_enabled", "base_url", "has_credentials", "last_test_status", "last_tested_at")
    list_filter = ("is_enabled", "provider", "last_test_status")
    search_fields = ("provider", "base_url")
    readonly_fields = ("last_tested_at", "last_test_status", "last_test_message", "created_at", "updated_at")

    def has_credentials(self, obj):
        return bool(obj.api_token_encrypted or obj.username_encrypted or obj.password_encrypted)

    has_credentials.boolean = True
    has_credentials.short_description = "Credentials"
