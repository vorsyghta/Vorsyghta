"""Onboarding API router.

Dedicated onboarding persistence surface, separate from the knowledge base.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field

try:
    from typing import Literal
except ImportError:  # pragma: no cover
    from typing_extensions import Literal
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from vorsyghta.db.session import get_session_dep
from vorsyghta.db.models.onboarding import (
    OnboardingProfileRecord,
    OnboardingUseCasesRecord,
    OnboardingEnvironmentsRecord,
    OnboardingReviewRecord,
    OnboardedSourceRecord,
)
from vorsyghta.db.models.auth import UserRecord

router = APIRouter(prefix="/onboarding", tags=["Onboarding"])


class OnboardingProfileIn(BaseModel):
    industry: str = Field(..., min_length=2, max_length=80)
    company_size: str = Field(..., pattern=r"^(1-10|11-50|51-200|201-1000|1000\+)$")
    regions: str = Field(..., min_length=2, max_length=160)
    security_maturity: str = Field(..., min_length=1, max_length=32)
    compliance_frameworks: List[str] = Field(default_factory=list)


class OnboardingUseCasesIn(BaseModel):
    capabilities: List[str] = Field(..., min_length=1)
    success_criteria: str = Field(..., max_length=600)


class OnboardingEnvironmentsIn(BaseModel):
    adapter_categories: List[str] = Field(default_factory=list)
    cloud_providers: List[str] = Field(default_factory=list)
    sanctioned_targets_only: bool = True


class OnboardingReviewIn(BaseModel):
    terms_accepted: bool = True
    acceptable_use_accepted: bool = True


class OnboardingOut(BaseModel):
    id: str
    message: str = "Saved."


class OnboardedSourceIn(BaseModel):
    """Onboard a client environment as a GitHub repository or Docker image.

    ``secret_ref`` is a *reference* to a credential (environment variable name
    or vault key) — never the credential itself. Public repositories and public
    images need no ``secret_ref``.
    """

    source_type: Literal["github", "docker_image"]
    name: str = Field(..., min_length=2, max_length=200)
    locator: str = Field(..., min_length=2, max_length=400)
    branch: str = Field("", max_length=200)
    dockerfile: str = Field("Dockerfile", max_length=400)
    secret_ref: str = Field("", max_length=200)
    build: bool = Field(False, description="Build the image from the repository (docker_image only)")


class OnboardedSourceOut(BaseModel):
    id: str
    source_type: str
    name: str
    locator: str
    branch: str
    dockerfile: str
    secret_ref: str
    last_sync_status: str
    last_sync_at: Optional[datetime] = None
    summary: Dict[str, Any] = Field(default_factory=dict)
    created_at: Optional[datetime] = None


class OnboardedSourceListOut(BaseModel):
    sources: List[OnboardedSourceOut]
    total: int


class SourceSyncOut(BaseModel):
    id: str
    status: str
    documents: int = 0
    assets: int = 0
    errors: List[str] = Field(default_factory=list)


async def get_current_user_db(db: AsyncSession) -> UserRecord:
    user = await db.scalar(select(UserRecord).limit(1))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


@router.post("/profile", response_model=OnboardingOut, status_code=status.HTTP_201_CREATED)
async def create_onboarding_profile(profile: OnboardingProfileIn, db: AsyncSession = Depends(get_session_dep)):
    user = await get_current_user_db(db)
    rec = OnboardingProfileRecord(
        user_id=user.user_id,
        tenant_id=user.tenant_id or user.current_tenant_id or "",
        industry=profile.industry,
        company_size=profile.company_size,
        regions=profile.regions,
        security_maturity=profile.security_maturity,
        compliance_frameworks=profile.compliance_frameworks,
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)
    return OnboardingOut(id=rec.id)


@router.post("/use-cases", response_model=OnboardingOut, status_code=status.HTTP_201_CREATED)
async def create_onboarding_use_cases(data: OnboardingUseCasesIn, db: AsyncSession = Depends(get_session_dep)):
    user = await get_current_user_db(db)
    rec = OnboardingUseCasesRecord(
        user_id=user.user_id,
        tenant_id=user.tenant_id or user.current_tenant_id or "",
        capabilities=data.capabilities,
        success_criteria=data.success_criteria,
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)
    return OnboardingOut(id=rec.id)


@router.post("/environments", response_model=OnboardingOut, status_code=status.HTTP_201_CREATED)
async def create_onboarding_environments(data: OnboardingEnvironmentsIn, db: AsyncSession = Depends(get_session_dep)):
    user = await get_current_user_db(db)
    rec = OnboardingEnvironmentsRecord(
        user_id=user.user_id,
        tenant_id=user.tenant_id or user.current_tenant_id or "",
        adapter_categories=data.adapter_categories,
        cloud_providers=data.cloud_providers,
        sanctioned_targets_only=data.sanctioned_targets_only,
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)
    return OnboardingOut(id=rec.id)


@router.post("/review", response_model=OnboardingOut, status_code=status.HTTP_201_CREATED)
async def create_onboarding_review(data: OnboardingReviewIn, db: AsyncSession = Depends(get_session_dep)):
    user = await get_current_user_db(db)
    rec = OnboardingReviewRecord(
        user_id=user.user_id,
        tenant_id=user.tenant_id or user.current_tenant_id or "",
        terms_accepted=data.terms_accepted,
        acceptable_use_accepted=data.acceptable_use_accepted,
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)
    # Mark onboarding complete
    user.onboarding_complete = True
    await db.commit()
    return OnboardingOut(id=rec.id)


# =============================================================================
# Onboarded environment sources — GitHub repos and Docker images
# =============================================================================


def _source_out(rec: OnboardedSourceRecord) -> OnboardedSourceOut:
    return OnboardedSourceOut(
        id=rec.id,
        source_type=rec.source_type,
        name=rec.name,
        locator=rec.locator,
        branch=rec.branch or "",
        dockerfile=rec.dockerfile or "Dockerfile",
        secret_ref=rec.secret_ref or "",
        last_sync_status=rec.last_sync_status,
        last_sync_at=rec.last_sync_at,
        summary=dict(rec.summary or {}),
        created_at=rec.created_at,
    )


@router.post("/sources", response_model=OnboardedSourceOut, status_code=status.HTTP_201_CREATED)
async def onboard_source(data: OnboardedSourceIn, db: AsyncSession = Depends(get_session_dep)):
    """Onboard a client environment as a GitHub repository or Docker image.

    Only a credential *reference* is persisted; the secret itself is resolved at
    sync time from the configured provider.
    """
    user = await get_current_user_db(db)
    rec = OnboardedSourceRecord(
        tenant_id=user.tenant_id or user.current_tenant_id or "",
        created_by=user.user_id,
        source_type=data.source_type,
        name=data.name,
        locator=data.locator,
        branch=data.branch,
        dockerfile=data.dockerfile,
        secret_ref=data.secret_ref,
        summary={"build": data.build} if data.build else {},
    )
    db.add(rec)
    await db.commit()
    await db.refresh(rec)
    return _source_out(rec)


@router.get("/sources", response_model=OnboardedSourceListOut)
async def list_onboarded_sources(
    source_type: Optional[str] = None,
    db: AsyncSession = Depends(get_session_dep),
):
    """List onboarded environment sources for the current tenant."""
    user = await get_current_user_db(db)
    tenant_id = user.tenant_id or user.current_tenant_id or ""
    stmt = select(OnboardedSourceRecord).where(OnboardedSourceRecord.tenant_id == tenant_id)
    if source_type:
        stmt = stmt.where(OnboardedSourceRecord.source_type == source_type)
    rows = (await db.execute(stmt.order_by(OnboardedSourceRecord.created_at.desc()))).scalars().all()
    return OnboardedSourceListOut(sources=[_source_out(r) for r in rows], total=len(rows))


@router.post("/sources/{source_id}/sync", response_model=SourceSyncOut)
async def sync_onboarded_source(source_id: str, db: AsyncSession = Depends(get_session_dep)):
    """Sync an onboarded source into the tenant's client-data profile.

    github → clone the repository and inventory manifests, CI workflows and
    build definitions. docker_image → build (optional) and inspect the image.
    """
    user = await get_current_user_db(db)
    rec = await db.scalar(select(OnboardedSourceRecord).where(OnboardedSourceRecord.id == source_id))
    if not rec or rec.tenant_id != (user.tenant_id or user.current_tenant_id or ""):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Onboarded source not found")

    from vorsyghta.client_data.config import (
        ClientDataConfig,
        ClientDataSourceConfig,
        SecretRef,
        SourceType,
    )
    from vorsyghta.client_data.credentials import EnvCredentialProvider
    from vorsyghta.client_data.manager import ClientDataManager

    provider = EnvCredentialProvider()
    secret_ref = SecretRef(name=rec.secret_ref) if rec.secret_ref else None
    settings = {"workdir": "~/.vorsyghta/client_data"}
    if rec.source_type == "github":
        settings["repository"] = rec.locator
        settings["branch"] = rec.branch
    else:
        settings["image"] = rec.locator
        settings["repository"] = (rec.summary or {}).get("repository", "")
        settings["dockerfile"] = rec.dockerfile or "Dockerfile"

    source_config = ClientDataSourceConfig(
        name=f"onboarded-{rec.id}",
        type=SourceType(rec.source_type),
        enabled=True,
        tenant_id=rec.tenant_id,
        settings=settings,
    )
    if secret_ref:
        source_config.credentials.token = secret_ref

    manager = ClientDataManager(ClientDataConfig(enabled=True, tenants=[], default_secret_provider=SecretProvider.ENV))

    source = manager._build_source(source_config, provider)
    if source is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown source type: {rec.source_type}",
        )

    # One acquisition pass. ClientDataSource.sync() authenticates, fetches and
    # normalizes in a single call; re-calling fetch() would clone/inspect twice.
    result = await source.sync()
    if result.status == "success" and result.profile is not None:
        profile = result.profile
        rec.summary = {
            "documents": result.documents_count,
            "assets": result.assets_count,
            "docker_images": [a.metadata.get("docker_image") for a in profile.assets if a.metadata.get("docker_image")],
            "docker_buildable": any(a.metadata.get("docker_buildable") for a in profile.assets),
            "build": (rec.summary or {}).get("build", False),
        }
    rec.last_sync_status = result.status
    rec.last_sync_at = datetime.utcnow()
    await db.commit()

    return SourceSyncOut(
        id=rec.id,
        status=result.status,
        documents=(rec.summary or {}).get("documents", 0),
        assets=(rec.summary or {}).get("assets", 0),
        errors=result.errors,
    )


@router.delete("/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_onboarded_source(source_id: str, db: AsyncSession = Depends(get_session_dep)):
    """Remove an onboarded source record."""
    user = await get_current_user_db(db)
    rec = await db.scalar(select(OnboardedSourceRecord).where(OnboardedSourceRecord.id == source_id))
    if not rec or rec.tenant_id != (user.tenant_id or user.current_tenant_id or ""):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Onboarded source not found")
    await db.delete(rec)
    await db.commit()
    return None
