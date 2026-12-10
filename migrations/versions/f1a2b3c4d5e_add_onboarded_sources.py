"""add onboarded_sources table

Revision ID: f1a2b3c4d5e
Revises: 1c6cdf2b1ccd
Create Date: 2026-12-09 10:00:00.000000

Adds the durable, tenant-bound connection record used by analysts and operators
to onboard a client environment as a GitHub repository or a Docker image.

Credentials are never persisted: the row stores a secret *reference* only.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f1a2b3c4d5e"
down_revision: Union[str, None] = "1c6cdf2b1ccd"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "onboarded_sources",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("created_by", sa.String(), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("locator", sa.String(length=400), nullable=False),
        sa.Column("branch", sa.String(length=200), server_default="", nullable=False),
        sa.Column("dockerfile", sa.String(length=400), server_default="Dockerfile", nullable=False),
        sa.Column("secret_ref", sa.String(length=200), server_default="", nullable=False),
        sa.Column("last_sync_status", sa.String(length=32), server_default="pending", nullable=False),
        sa.Column("last_sync_at", sa.DateTime(), nullable=True),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.tenant_id"]),
        sa.ForeignKeyConstraint(["created_by"], ["users.user_id"]),
    )
    op.create_index(op.f("ix_onboarded_sources_tenant_id"), "onboarded_sources", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_onboarded_sources_created_by"), "onboarded_sources", ["created_by"], unique=False)
    op.create_index(op.f("ix_onboarded_sources_source_type"), "onboarded_sources", ["source_type"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_onboarded_sources_source_type"), table_name="onboarded_sources")
    op.drop_index(op.f("ix_onboarded_sources_created_by"), table_name="onboarded_sources")
    op.drop_index(op.f("ix_onboarded_sources_tenant_id"), table_name="onboarded_sources")
    op.drop_table("onboarded_sources")