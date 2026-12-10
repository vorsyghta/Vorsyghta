"""Docker image source adapter.

Registers a container image the client owns — either one already pushed to a
registry (``owner/app:tag``) or one built from an authorized GitHub
repository — and maps it to a :class:`ClientProfile`:

* the image is recorded as an :class:`~vorsyghta.client_data.models.Asset`
  with ``asset_type="container_image"`` and ``metadata.docker_image`` so the
  analyst can see it in the environments inventory;
* image configuration (exposed ports, workdir, env keys, entrypoint) is read
  through the Docker Engine API to enrich the asset record. Credentials resolve
  from the configured :class:`~vorsyghta.client_data.credentials.CredentialProvider`
  and are never written to the profile.

The adapter deliberately does NOT start, attach to, or execute the image.
"""

import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional

from vorsyghta.client_data.config import ClientDataSourceConfig
from vorsyghta.client_data.credentials import CredentialProvider
from vorsyghta.client_data.models import Asset, ClientProfile, Document
from .base import ClientDataSource

_DEFAULT_HOSTS = [
    "unix:///var/run/docker.sock",
    "npipe:////./pipe/docker_engine",
    "tcp://127.0.0.1:2375",
]


class DockerImageSource(ClientDataSource):
    """Register a client-owned container image and read its configuration."""

    def __init__(
        self,
        config: ClientDataSourceConfig,
        credentials: CredentialProvider,
    ):
        super().__init__(config, credentials)
        settings = self.config.settings
        self.image = settings.get("image", "").strip()
        self.registry = settings.get("registry", "").strip()
        self.docker_host = settings.get("docker_host", "").strip()
        # Optional: build from an authorized GitHub repository instead of
        # pulling from a registry.
        self.repository = settings.get("repository", "").strip()
        self.dockerfile = settings.get("dockerfile", "Dockerfile")
        self.workdir = Path(settings.get("workdir", "~/.vorsyghta/client_data")).expanduser()
        self._client = None

    # ---- ClientDataSource contract ----------------------------------------

    async def authenticate(self) -> bool:
        if not self.image:
            return False
        # A registry credential is only required for non-public images; a
        # public image authenticates fine without one.
        self._docker_credentials = await self._resolve_registry_credentials()
        return True

    async def fetch(self) -> ClientProfile:
        if self.repository:
            image = self._build_from_repository()
        else:
            image = self.image
        inspection = await self._inspect(image)
        return self.normalize({"image": image, "inspection": inspection})

    def normalize(self, raw_data: Any) -> ClientProfile:
        data = raw_data if isinstance(raw_data, dict) else {}
        image = data.get("image") or self.image
        inspection = data.get("inspection") or {}

        asset = Asset(
            source_id=f"docker_image:{image}",
            name=image,
            asset_type="container_image",
            os=None,
            services=self._exposed_services(inspection),
            tags=["docker"],
            metadata={
                "docker_image": image,
                "registry": self.registry or self._registry_of(image),
                "exposed_ports": sorted(self._exposed_ports(inspection)),
                "env_keys": sorted(self._env_keys(inspection)),
                "entrypoint": inspection.get("Config", {}).get("Entrypoint") or [],
                "cmd": inspection.get("Config", {}).get("Cmd") or [],
                "workdir": inspection.get("Config", {}).get("WorkingDir") or "",
                "author": inspection.get("Author") or "",
                "docker_buildable": bool(self.repository),
                "repository": self.repository or "",
            },
        )

        return ClientProfile(
            tenant_id=self.config.tenant_id,
            name=image,
            assets=[asset],
            documents=[
                Document(
                    source_id=f"docker_image:{image}:config",
                    name=f"{image} — image configuration",
                    path=image,
                    mime_type="application/json",
                    metadata={
                        "role": "assessment scope",
                        "docker_image": image,
                    },
                )
            ],
            metadata={
                "docker_images": [image],
                "source_type": self.config.type.value,
            },
        )

    # ---- image acquisition ------------------------------------------------

    async def _resolve_registry_credentials(self) -> Optional[Dict[str, str]]:
        creds: Dict[str, str] = {}
        username = await self._secret(self.config.credentials.username)
        password = await self._secret(self.config.credentials.password)
        token = await self._secret(self.config.credentials.token)
        if username and password:
            creds = {"username": username, "password": password}
        elif token:
            # Registry tokens are used with the _token_ convention.
            creds = {"username": "_token_", "password": token}
        return creds or None

    async def _secret(self, ref) -> Optional[str]:
        if ref is None:
            return None
        try:
            value = (await self.credentials.get_required(ref)).strip()
        except Exception:
            return None
        return value or None

    def _build_from_repository(self) -> str:
        """Build the image from an authorized local clone (or pull it)."""
        repo_path = Path(self.workdir) / "repositories" / self.repository.strip("/")
        if not (repo_path / ".git").exists():
            raise RuntimeError(f"repository {self.repository} is not cloned yet; sync a github source first")
        client = self._get_client()
        image, build_logs = client.images.build(
            path=str(repo_path),
            dockerfile=self.dockerfile,
            tag=self.image,
            rm=True,
        )
        if not image:
            raise RuntimeError(f"docker build produced no image for {self.repository}")
        return self.image

    def _get_client(self):
        if self._client is None:
            try:
                import docker  # type: ignore
            except ImportError as exc:  # pragma: no cover - depends on host
                raise ImportError("docker package required: pip install docker") from exc
            for host in self._docker_candidates():
                try:
                    self._client = docker.DockerClient(base_url=host)
                    self._client.ping()
                    return self._client
                except Exception:  # noqa: BLE001 - try the next candidate
                    continue
            self._client = docker.from_env()
        return self._client

    def _docker_candidates(self) -> List[str]:
        candidates = []
        if self.docker_host:
            candidates.append(self.docker_host)
        env_url = _env_docker_host()
        if env_url:
            candidates.append(env_url)
        candidates.extend(_DEFAULT_HOSTS)
        # Preserve order while dropping duplicates.
        seen = set()
        ordered = []
        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                ordered.append(candidate)
        return ordered

    async def _inspect(self, image: str) -> Dict[str, Any]:
        def _load() -> Dict[str, Any]:
            client = self._get_client()
            if self._docker_credentials:
                try:
                    client.login(**self._docker_credentials)
                except Exception:  # noqa: BLE001 - public images need no login
                    pass
            try:
                return client.images.get(image).attrs
            except Exception:
                # Not local yet — pull from the registry, then re-inspect.
                client.images.pull(image)
                return client.images.get(image).attrs

        return await asyncio.get_event_loop().run_in_executor(None, _load)

    # ---- inspection mapping -----------------------------------------------

    @staticmethod
    def _registry_of(image: str) -> str:
        if "/" not in image:
            return "docker.io"
        first, rest = image.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            return first
        return "docker.io"

    @staticmethod
    def _exposed_ports(inspection: Dict[str, Any]) -> set:
        config = inspection.get("Config") or {}
        ports = config.get("ExposedPorts") or {}
        result = set()
        for entry in ports:
            if isinstance(entry, dict):
                result.add(entry.get("ContainerPort") or "")
            else:
                result.add(str(entry))
        return {p for p in result if p}

    @staticmethod
    def _exposed_services(inspection: Dict[str, Any]) -> List[str]:
        services = []
        for port in sorted(
            DockerImageSource._exposed_ports(inspection),
            key=lambda value: (len(value), value),
        ):
            label = port.split("/", 1)[0]
            services.append(label)
        return services

    @staticmethod
    def _env_keys(inspection: Dict[str, Any]) -> set:
        config = inspection.get("Config") or {}
        keys = set()
        for entry in config.get("Env") or []:
            if isinstance(entry, str) and "=" in entry:
                keys.add(entry.split("=", 1)[0])
        return keys


def _env_docker_host() -> Optional[str]:
    import os

    return os.environ.get("DOCKER_HOST")


__all__ = ["DockerImageSource"]
