from django.urls import path

from .views import (
    integration_health,
    integration_detail,
    integration_list,
    integration_test,
    integration_upsert,
)

urlpatterns = [
    path("", integration_list, name="integration-list"),
    path("upsert/", integration_upsert, name="integration-upsert"),
    path("health/", integration_health, name="integration-health"),
    path("<str:provider>/", integration_detail, name="integration-detail"),
    path("<str:provider>/test/", integration_test, name="integration-test"),
]
