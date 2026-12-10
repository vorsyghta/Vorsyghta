"""GitHub repository source adapter.

Clones a client's (authorized) GitHub repository into the tenant-scoped
working directory and maps its contents to a :class:`ClientProfile`:

* manifests (``requirements*.txt``, ``pyproject.toml``, ``package.json``,
  ``go.mod``, ``pom.xml``, ``Dockerfile*``, ``docker-compose*.yml``) surface
  as :class:`Document` records — the technology inventory an analyst needs for
  scoping.
* workflow files under ``.github/workflows`` surface the CI/CD pipeline
  surface for review.
* a repository that owns a build definition becomes an image-build candidate,
  reported as an :class:`~vorsyghta.client_data.models.Asset` with
  ``asset_type="container_image"`` and ``metadata.docker_buildable=true``.

The adapter is read-only with respect to the remote (clone/fetch only) and
never executes code found inside the repository.
"""

import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from vorsyghta.client_data.config import ClientDataSourceConfig
from vorsyghta.client_data.credentials import CredentialProvider
from vorsyghta.client_data.models import Asset, ClientProfile, Document
from .base import ClientDataSource

# Manifests that describe a project's technology stack.
_MANIFEST_PATTERNS = [
    "requirements*.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "composer.json",
    "Cargo.toml",
    "Cargo.lock",
]

# Build definitions that mark the repo as a container-image candidate.
_BUILD_DEFINITIONS = [
    "Dockerfile",
    "Dockerfile.*",
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "Containerfile",
    "*.dockerfile",
]

_CI_WORKFLOW_DIR = ".github/workflows"

# Bounds so a pathological repo cannot blow up the profile.
_MAX_REPO_FILES = 500
_MAX_REPO_BYTES = 20 * 1024 * 1024


class GitHubRepoSource(ClientDataSource):
    """Clone an authorized GitHub repository and map it to a ClientProfile."""

    def __init__(
        self,
        config: ClientDataSourceConfig,
        credentials: CredentialProvider,
    ):
        super().__init__(config, credentials)
        settings = self.config.settings
        self.repository = settings.get("repository", "").strip().rstrip("/")
        self.branch = settings.get("branch", "")
        self.workdir = Path(settings.get("workdir", "~/.vorsyghta/client_data")).expanduser()
        self.depth = max(1, int(settings.get("depth", 1)))
        self.token: Optional[str] = None
        self._repo_dir = self._resolve_repo_dir()

    # ---- ClientDataSource contract ----------------------------------------

    async def authenticate(self) -> bool:
        if not self.repository or not self._looks_like_repository(self.repository):
            return False
        # Private repos need a token; public repos are anonymous-readable.
        self.token = await self._resolve_token()
        return True

    async def fetch(self) -> ClientProfile:
        if self._is_git_repo(self._repo_dir):
            self._pull()
        else:
            self._clone()
        return self.normalize(self._inventory())

    def normalize(self, raw_data: Any) -> ClientProfile:
        files: List[Dict[str, Any]] = raw_data if isinstance(raw_data, list) else []

        documents = [self._to_document(f) for f in files if f.get("kind") == "document"]
        image_assets = [
            self._to_image_asset(f) for f in files if f.get("kind") == "build_definition" and f.get("publishable")
        ]

        # A repository with no recognizable inventory is not a useful profile,
        # but it is not an error either — the overview record still records
        # that the scope target was connected.
        documents.append(
            Document(
                source_id=f"{self.repository}:overview",
                name=f"{self._repository_name()} — repository overview",
                path=self.repository,
                mime_type="text/plain",
                metadata={
                    "repository": self.repository,
                    "branch": self.branch or "default",
                    "role": "assessment scope",
                },
            )
        )

        return ClientProfile(
            tenant_id=self.config.tenant_id,
            name=self._repository_name(),
            documents=documents,
            assets=image_assets,
            metadata={
                "repositories": [self.repository],
                "source_type": self.config.type.value,
            },
        )

    # ---- repository identity -----------------------------------------------

    @staticmethod
    def _looks_like_repository(value: str) -> bool:
        """Accept ``owner/name``, a full URL, or an ``git@github.com:`` locator."""
        if not value or "/" not in value:
            return False
        if "://" in value:
            return value.startswith("https://") or value.startswith("http://")
        if "@" in value:
            return value.startswith("git@")
        return bool(value.split("/", 1)[0]) and bool(value.split("/", 1)[1])

    def _repository_name(self) -> str:
        slug = self.repository.rstrip("/")
        if slug.endswith(".git"):
            slug = slug[: -len(".git")]
        return slug.rsplit("/", 1)[-1] or slug

    def _resolve_repo_dir(self) -> Path:
        """Local working directory for this repository.

        ``owner/name`` clones into ``<workdir>/repositories/owner/name``. URL
        locators are flattened into a single path-safe directory component so a
        ``file:///abs/path`` remote cannot nest the clone under the host
        filesystem path.
        """
        slug = self.repository
        if slug.endswith(".git"):
            slug = slug[: -len(".git")]
        if slug.startswith("git@"):
            # git@host:owner/name.git -> host/owner/name
            slug = slug[len("git@") :].replace(":", "/", 1)
        if "://" in slug:
            scheme, _, rest = slug.partition("://")
            # Reject anything git would not treat as a path we can derive a
            # name from (e.g. a local file:///abs/path remote).
            if scheme in ("http", "https"):
                slug = rest
            else:
                slug = rest.replace("/", "_")
        if "@" in slug:
            slug = slug.split("@", 1)[1]
        owner, _, name = slug.partition("/")
        if not owner or not name:
            owner, name = "_unknown", slug or "_unknown"
        return self.workdir / "repositories" / owner / name

    def _auth_url(self) -> Optional[str]:
        """Token-bearing remote URL, or ``None`` when authenticating anonymously.

        ``owner/name`` becomes a GitHub HTTPS URL carrying the token; any other
        locator (https://, file://, git@…) is used as given — a token cannot be
        injected into arbitrary remote schemes.
        """
        if not self.token:
            return None
        if "://" in self.repository or self.repository.startswith("git@"):
            return self.repository
        return f"https://x-access-token:{self.token}@github.com/{self.repository}.git"

    # ---- git plumbing -----------------------------------------------------

    async def _resolve_token(self) -> Optional[str]:
        for ref in (
            self.config.credentials.token,
            self.config.credentials.api_key,
            self.config.credentials.password,
        ):
            if ref is None:
                continue
            try:
                value = (await self.credentials.get_required(ref)).strip()
            except Exception:
                continue
            if value:
                return value
        return None

    def _clone(self) -> None:
        self._repo_dir.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone", "--quiet", f"--depth={self.depth}"]
        if self.branch:
            cmd += ["--branch", self.branch]
        # Clone the remote exactly as configured: owner/name maps to GitHub,
        # while any URL (https://, file://, git@host:...) is passed to git
        # unchanged so non-GitHub and local remotes work too.
        url = self._auth_url() or self._clone_url()
        proc = subprocess.run(
            cmd + [url, str(self._repo_dir)],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed for {self.repository}: {proc.stderr.strip()[:300]}")

    def _clone_url(self) -> str:
        if "://" in self.repository or self.repository.startswith("git@"):
            return self.repository
        return f"https://github.com/{self.repository}.git"

    def _pull(self) -> None:
        """Best-effort refresh of an already-cloned repo; a stale tree is still usable."""
        url = self._auth_url()
        if not url:
            return
        try:
            subprocess.run(
                ["git", "-C", str(self._repo_dir), "fetch", "--quiet", url],
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except Exception:  # noqa: BLE001 - cached clone remains usable
            pass

    @staticmethod
    def _is_git_repo(path: Path) -> bool:
        return path.is_dir() and (path / ".git").exists()

    # ---- inventory --------------------------------------------------------

    def _inventory(self) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        for pattern in _MANIFEST_PATTERNS:
            for match in self._repo_dir.glob(pattern):
                if not match.is_file():
                    continue
                entries.append(self._entry(match, "document", "manifest"))

        for pattern in _BUILD_DEFINITIONS:
            for match in self._repo_dir.glob(pattern):
                if not match.is_file():
                    continue
                entries.append(
                    self._entry(match, "build_definition", "build definition", publishable=self._is_publishable(match))
                )

        workflow_dir = self._repo_dir / _CI_WORKFLOW_DIR
        if workflow_dir.is_dir():
            for match in workflow_dir.glob("*.yml"):
                entry = self._entry(match, "document", "ci workflow")
                entry["last_commit"] = self._last_commit_for(match)
                entries.append(entry)

        # Bound the total inventory by count and raw size.
        bounded: List[Dict[str, Any]] = []
        total_bytes = 0
        for entry in entries:
            size = int(entry.get("size_bytes") or 0)
            if len(bounded) >= _MAX_REPO_FILES or total_bytes + size > _MAX_REPO_BYTES:
                break
            total_bytes += size
            bounded.append(entry)
        return bounded

    def _entry(
        self,
        match: Path,
        kind: str,
        role: str,
        publishable: Optional[bool] = None,
    ) -> Dict[str, Any]:
        stat = match.stat()
        entry: Dict[str, Any] = {
            "kind": kind,
            "path": str(match.relative_to(self._repo_dir)),
            "name": match.name,
            "size_bytes": stat.st_size,
            "last_modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc),
            "role": role,
        }
        if publishable is not None:
            entry["publishable"] = publishable
        return entry

    @staticmethod
    def _is_publishable(match: Path) -> bool:
        """True when the file actually yields a container image.

        A ``Dockerfile`` always counts. A compose file counts only when it
        declares a build context or an image.
        """
        name = match.name.lower()
        if name.startswith("dockerfile") or name.endswith(".dockerfile") or name == "containerfile":
            return True
        try:
            text = match.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        import re

        return bool(re.search(r"^\s*(build|image)\s*:", text, re.MULTILINE))

    def _last_commit_for(self, path: Path) -> str:
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(self._repo_dir),
                    "log",
                    "-1",
                    "--format=%H",
                    "--",
                    str(path.relative_to(self._repo_dir)),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except Exception:  # noqa: BLE001
            return ""
        return proc.stdout.strip()

    def _to_document(self, file_data: Dict[str, Any]) -> Document:
        return Document(
            source_id=f"{self.repository}:{file_data.get('path', '')}",
            name=file_data.get("name", ""),
            path=file_data.get("path", ""),
            mime_type="text/plain",
            size_bytes=file_data.get("size_bytes"),
            last_modified=file_data.get("last_modified"),
            metadata={
                "repository": self.repository,
                "role": file_data.get("role", "manifest"),
                "last_commit": file_data.get("last_commit", ""),
            },
        )

    def _to_image_asset(self, file_data: Dict[str, Any]) -> Asset:
        return Asset(
            source_id=f"{self.repository}:{file_data.get('path', '')}",
            name=f"{self._repository_name()} (buildable image)",
            asset_type="container_image",
            services=[],
            tags=["github", "docker"],
            metadata={
                "repository": self.repository,
                "build_definition": file_data.get("path", ""),
                "docker_buildable": True,
            },
        )


__all__ = ["GitHubRepoSource"]
