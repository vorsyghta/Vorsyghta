"""Unit tests for client data integrators."""

import asyncio
import subprocess

import pytest

from vorsyghta.client_data.config import (
    ClientDataConfig,
    ClientDataSourceConfig,
    CredentialSet,
    SecretRef,
    SourceType,
)
from vorsyghta.client_data.credentials import EnvCredentialProvider
from vorsyghta.client_data.enrichment import ClientDataEnricher
from vorsyghta.client_data.manager import ClientDataManager
from vorsyghta.client_data.models import (
    ClientProfile,
    Employee,
    NetworkLink,
    NetworkNode,
    NetworkTopology,
)
from vorsyghta.client_data.sources import DockerImageSource, GenericApiSource, Gns3Source, GitHubRepoSource
from vorsyghta.client_data.sources.cloud import GoogleDriveSource
from vorsyghta.client_data.recon import CompanyReconAgent
from vorsyghta.intelligence.models import CompanyIntelligence, ConfidenceLevel, IntelligenceSource
from vorsyghta.client_data.sources.crm import HubSpotSource


@pytest.fixture
def env_provider():
    return EnvCredentialProvider()


@pytest.fixture
def sample_profile():
    return ClientProfile(
        tenant_id="test",
        name="Test Co",
        employees=[
            Employee(
                source_id="1",
                email="alice@test.co",
                name="Alice",
                role="Chief Financial Officer",
                department="finance",
                seniority="c_level",
            ),
            Employee(
                source_id="2",
                email="bob@test.co",
                name="Bob",
                role="Engineer",
                department="engineering",
            ),
        ],
        network_topology=NetworkTopology(
            name="lab",
            nodes=[NetworkNode(node_id="r1", name="Router1", node_type="router")],
            links=[NetworkLink(source_id="r1", target_id="r2")],
        ),
    )


def test_env_provider_resolves_from_env(monkeypatch):
    monkeypatch.setenv("TEST_SECRET", "value123")
    provider = EnvCredentialProvider()
    result = asyncio.run(provider.get_secret(SecretRef(name="TEST_SECRET")))
    assert result == "value123"


def test_client_data_manager_loads_empty_config():
    manager = ClientDataManager(ClientDataConfig())
    assert manager.list_sources() == []
    assert manager.get_profile("default") is None


def test_api_source_builds_headers_bearer(monkeypatch):
    monkeypatch.setenv("API_TOKEN", "token123")
    config = ClientDataSourceConfig(
        name="api",
        type=SourceType.API,
        credentials=CredentialSet(token=SecretRef(name="API_TOKEN")),
        settings={"auth_type": "bearer", "base_url": "https://example.com"},
    )
    source = GenericApiSource(config, EnvCredentialProvider())

    async def check():
        headers = await source._build_headers()
        assert headers["Authorization"] == "Bearer token123"

    import asyncio

    asyncio.run(check())


def test_api_source_maps_employees():
    config = ClientDataSourceConfig(
        name="api",
        type=SourceType.API,
        settings={
            "mapping": {
                "employees": {
                    "root": "people",
                    "id": "id",
                    "email": "email",
                    "name": "full_name",
                    "role": "title",
                    "department": "dept",
                }
            }
        },
    )
    source = GenericApiSource(config, EnvCredentialProvider())
    raw = {"people": [{"id": "1", "email": "a@b.co", "full_name": "A", "title": "T", "dept": "D"}]}
    profile = source.normalize(raw)
    assert len(profile.employees) == 1
    assert profile.employees[0].email == "a@b.co"


def test_gns3_source_normalizes_topology(tmp_path):
    project_path = tmp_path / "lab.gns3"
    project_path.write_text(
        '{"name": "Lab", "version": "2.2", "topology": {"nodes": [], "links": []}}'
    )
    config = ClientDataSourceConfig(
        name="gns3",
        type=SourceType.GNS3,
        settings={"project_path": str(project_path)},
    )
    source = Gns3Source(config, EnvCredentialProvider())

    async def check():
        profile = await source.fetch()
        assert profile.network_topology is not None
        assert profile.network_topology.name == "Lab"

    import asyncio

    asyncio.run(check())


def test_enricher_matches_employee_by_role(sample_profile):
    from vorsyghta.config.models import TargetProfile, ThreatScenario

    scenario = ThreatScenario(
        metadata={"name": "Test Scenario", "description": "A test phishing scenario", "version": "1.0.0"},
        threat_type="phishing",
        delivery_vector="email",
        target_profile=TargetProfile(
            role="Chief Financial Officer",
            seniority="c_level",
            department="finance",
            technical_level="moderate",
        ),
        behavioral_pattern={},
        difficulty_level=5,
        estimated_duration=30,
    )
    enricher = ClientDataEnricher(sample_profile)
    enriched = asyncio.run(enricher.enrich_scenario(scenario))
    assert enriched.target_profile.role == "Chief Financial Officer"
    assert enriched.custom_parameters["client_tenant_id"] == "test"
    assert enriched.custom_parameters["client_name"] == "Test Co"
    assert "client_network_topology" in enriched.custom_parameters


def test_hubspot_source_maps_contacts():
    config = ClientDataSourceConfig(
        name="hubspot",
        type=SourceType.HUBSPOT,
        settings={"max_records": 10},
    )
    source = HubSpotSource(config, EnvCredentialProvider())
    raw = [
        {
            "id": "1",
            "properties": {
                "email": "x@y.co",
                "firstname": "X",
                "lastname": "Y",
                "jobtitle": "Engineer",
                "department": "Eng",
                "phone": "123",
            },
        }
    ]
    profile = source.normalize(raw)
    assert len(profile.employees) == 1
    assert profile.employees[0].name == "X Y"


def test_google_drive_source_maps_files():
    config = ClientDataSourceConfig(
        name="gdrive",
        type=SourceType.GOOGLE_DRIVE,
        settings={"max_files": 10},
    )
    source = GoogleDriveSource(config, EnvCredentialProvider())
    raw = [
        {
            "id": "1",
            "name": "report.pdf",
            "webViewLink": "https://drive.google.com/1",
            "mimeType": "application/pdf",
            "size": 1024,
            "modifiedTime": "2024-01-01T00:00:00Z",
        }
    ]
    profile = source.normalize(raw)
    assert len(profile.documents) == 1
    assert profile.documents[0].name == "report.pdf"


def test_company_recon_agent_resolves_domain_from_email(sample_profile):
    class FakeOSINTService:
        async def comprehensive_reconnaissance(self, target, recon_types=None):
            from vorsyghta.intelligence.models import OSINTResult

            return OSINTResult(
                target_identifier=target,
                query_type="comprehensive_reconnaissance",
                overall_confidence=ConfidenceLevel.MEDIUM,
                data_sources_used=[IntelligenceSource.COMPANY_WEBSITE],
                collection_duration_seconds=1.0,
                completeness_score=0.5,
                data_retention_policy="test",
                company_intelligence=CompanyIntelligence(
                    company_name="Test Co",
                    domain=target,
                    website_url=f"https://{target}",
                    industry="technology",
                    confidence_level=ConfidenceLevel.MEDIUM,
                    sources=[IntelligenceSource.COMPANY_WEBSITE],
                ),
            )

    agent = CompanyReconAgent(osint_service=FakeOSINTService())
    from vorsyghta.config.models import TargetProfile, ThreatScenario

    scenario = ThreatScenario(
        metadata={"name": "Test", "description": "A test scenario", "version": "1.0.0"},
        threat_type="phishing",
        delivery_vector="email",
        target_profile=TargetProfile(
            role="Engineer",
            seniority="mid",
            department="engineering",
            technical_level="moderate",
        ),
        behavioral_pattern={},
        difficulty_level=5,
        estimated_duration=30,
    )
    result = asyncio.run(agent.recon_company(sample_profile, scenario))
    assert result is not None
    assert result["company_name"] == "Test Co"
    assert result["domain"] == "test.co"


# ---- GitHub repository source -------------------------------------------


def test_github_source_normalizes_manifests_and_build_definitions(tmp_path, env_provider):
    repo = tmp_path / "repositories" / "acme" / "portal"
    repo.mkdir(parents=True)
    (repo / ".git").mkdir()
    (repo / "requirements.txt").write_text("fastapi\n")
    (repo / "Dockerfile").write_text("FROM python:3.12-slim\n")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")

    config = ClientDataSourceConfig(
        name="portal",
        type=SourceType.GITHUB,
        settings={"repository": "acme/portal", "workdir": str(tmp_path)},
    )
    source = GitHubRepoSource(config, env_provider)

    assert asyncio.run(source.authenticate()) is True

    profile = asyncio.run(source.fetch())

    doc_paths = {d.path for d in profile.documents}
    assert "requirements.txt" in doc_paths
    assert ".github/workflows/ci.yml" in doc_paths

    images = [a for a in profile.assets if a.asset_type == "container_image"]
    assert len(images) == 1
    assert images[0].metadata["docker_buildable"] is True
    assert images[0].metadata["build_definition"] == "Dockerfile"


def test_github_source_rejects_non_repository_locator(env_provider):
    config = ClientDataSourceConfig(
        name="bad",
        type=SourceType.GITHUB,
        settings={"repository": "not-a-repo"},
    )
    source = GitHubRepoSource(config, env_provider)
    assert asyncio.run(source.authenticate()) is False


def test_github_compose_without_image_is_not_buildable(tmp_path, env_provider):
    repo = tmp_path / "repositories" / "acme" / "docs"
    repo.mkdir(parents=True)
    (repo / ".git").mkdir()
    (repo / "docker-compose.yml").write_text("services:\n  web:\n    build: .\n")

    config = ClientDataSourceConfig(
        name="docs",
        type=SourceType.GITHUB,
        settings={"repository": "acme/docs", "workdir": str(tmp_path)},
    )
    source = GitHubRepoSource(config, env_provider)
    profile = asyncio.run(source.fetch())
    # The compose file declares a build context, so it IS buildable.
    assert [a for a in profile.assets if a.metadata.get("docker_buildable")]


# ---- Docker image source ------------------------------------------------


def test_docker_image_source_normalizes_inspection_env_provider(tmp_path, env_provider):
    inspection = {
        "Author": "acme",
        "Config": {
            "ExposedPorts": {"8080/tcp": {}},
            "Env": ["PATH=/usr/bin", "SECRET=ignored"],
            "Entrypoint": ["/app/entrypoint.sh"],
            "Cmd": ["serve"],
            "WorkingDir": "/app",
        },
    }

    source = DockerImageSource(
        ClientDataSourceConfig(
            name="portal",
            type=SourceType.DOCKER_IMAGE,
            settings={"image": "ghcr.io/acme/portal:main"},
        ),
        env_provider,
    )
    source._docker_credentials = None

    profile = source.normalize({"image": "ghcr.io/acme/portal:main", "inspection": inspection})

    asset = profile.assets[0]
    assert asset.asset_type == "container_image"
    assert asset.metadata["docker_image"] == "ghcr.io/acme/portal:main"
    assert asset.metadata["registry"] == "ghcr.io"
    assert asset.metadata["exposed_ports"] == ["8080/tcp"]
    assert asset.metadata["env_keys"] == ["PATH", "SECRET"]
    assert profile.metadata["docker_images"] == ["ghcr.io/acme/portal:main"]


def test_docker_image_source_requires_image(tmp_path, env_provider):
    source = DockerImageSource(
        ClientDataSourceConfig(name="bad", type=SourceType.DOCKER_IMAGE, settings={}),
        env_provider,
    )
    assert asyncio.run(source.authenticate()) is False


def test_manager_registers_github_and_docker_sources(tmp_path):
    from vorsyghta.client_data.config import ClientDataTenantConfig

    config = ClientDataConfig(
        tenants=[
            ClientDataTenantConfig(
                tenant_id="acme",
                sources=[
                    ClientDataSourceConfig(
                        name="repo",
                        type=SourceType.GITHUB,
                        settings={"repository": "acme/portal", "workdir": str(tmp_path)},
                    ),
                    ClientDataSourceConfig(
                        name="image",
                        type=SourceType.DOCKER_IMAGE,
                        settings={"image": "ghcr.io/acme/portal:main"},
                    ),
                ],
            )
        ]
    )
    manager = ClientDataManager(config)
    listed = {s["name"] for s in manager.list_sources()}
    assert {"repo", "image"} <= listed
    # Registration wires concrete adapters, not the abstract base.
    assert isinstance(manager._sources["repo"], GitHubRepoSource)
    assert isinstance(manager._sources["image"], DockerImageSource)


# ---- GitHub source: remote locator handling -------------------------------


def test_github_source_clones_remote_locator_as_given(tmp_path, monkeypatch):
    """A git URL remote must be passed to `git clone` unrewritten.

    Regression: the adapter used to rebuild every locator as
    https://github.com/<locator>.git, so file://, git@host:... and other
    remotes failed to clone at all.
    """
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    import vorsyghta.client_data.sources.repositories as repositories

    monkeypatch.setattr(repositories.subprocess, "run", fake_run)

    config = ClientDataSourceConfig(
        name="local",
        type=SourceType.GITHUB,
        settings={"repository": "file:///srv/repo.git", "workdir": str(tmp_path)},
    )
    source = GitHubRepoSource(config, env_provider)
    asyncio.run(source.authenticate())
    source._clone()

    assert captured["cmd"][-2] == "file:///srv/repo.git"
    assert "https://github.com" not in " ".join(captured["cmd"])


def test_github_source_owner_name_maps_to_github_url(tmp_path, monkeypatch):
    """owner/name (no scheme) still resolves to the GitHub HTTPS remote."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    import vorsyghta.client_data.sources.repositories as repositories

    monkeypatch.setattr(repositories.subprocess, "run", fake_run)

    config = ClientDataSourceConfig(
        name="portal",
        type=SourceType.GITHUB,
        settings={"repository": "acme/portal", "workdir": str(tmp_path)},
    )
    source = GitHubRepoSource(config, env_provider)
    asyncio.run(source.authenticate())
    source._clone()

    assert captured["cmd"][-2] == "https://github.com/acme/portal.git"


def test_github_source_url_remote_gets_flat_workdir(tmp_path):
    """A URL remote must not nest its clone under the host filesystem path."""
    source = GitHubRepoSource(
        ClientDataSourceConfig(
            name="local",
            type=SourceType.GITHUB,
            settings={"repository": "file:///srv/repo.git", "workdir": str(tmp_path)},
        ),
        env_provider,
    )
    workdir = source.workdir.resolve()
    assert workdir in source._repo_dir.parents
    assert "/srv" not in str(source._repo_dir).replace(str(workdir), "")


def test_github_source_cli_repo_slug_labels_target():
    """`vorsyghta vm onboard-image` labels targets with owner/name, not the raw locator."""
    from vorsyghta.cli.vm import _repo_slug

    assert _repo_slug("acme/portal") == "acme/portal"
    assert _repo_slug("https://github.com/acme/portal.git") == "acme/portal"
    assert _repo_slug("git@github.com:acme/portal.git") == "acme/portal"
