"""Persist artifact uploads and link scans to their source artifact.

Revision ID: 0003_artifact_uploads
Revises: 0002_governance
"""

from alembic import op
import sqlalchemy as sa

revision = "0003_artifact_uploads"
down_revision = "0002_governance"
branch_labels = None
depends_on = None

upload_status = sa.Enum("PENDING", "UPLOADING", "COMPLETED", "FAILED", "CANCELLED", name="uploadstatus")


def upgrade() -> None:
    op.create_table(
        "artifact_uploads",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", sa.String(36), nullable=True),
        sa.Column("original_filename", sa.String(512), nullable=False),
        sa.Column("sanitized_filename", sa.String(255), nullable=False),
        sa.Column("minio_bucket", sa.String(255), nullable=False),
        sa.Column("object_key", sa.String(1024), nullable=False),
        sa.Column("content_type", sa.String(255), nullable=True),
        sa.Column("total_size", sa.BigInteger(), nullable=False),
        sa.Column("uploaded_size", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("status", upload_status, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("error_detail", sa.String(255), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("scan_id", name="uq_artifact_uploads_scan_id"),
    )
    op.create_index("ix_artifact_upload_tenant_project", "artifact_uploads", ["organization_id", "project_id"])
    op.create_index("ix_artifact_uploads_organization_id", "artifact_uploads", ["organization_id"])
    op.create_index("ix_artifact_uploads_project_id", "artifact_uploads", ["project_id"])
    op.create_index("ix_artifact_uploads_scan_id", "artifact_uploads", ["scan_id"])
    op.create_index("ix_artifact_uploads_status", "artifact_uploads", ["status"])
    op.create_index("ix_artifact_uploads_sha256", "artifact_uploads", ["sha256"])
    op.add_column("scans", sa.Column("artifact_id", sa.String(36), nullable=True))
    op.create_index("ix_scans_artifact_id", "scans", ["artifact_id"], unique=True)
    op.create_foreign_key("fk_scans_artifact_id", "scans", "artifact_uploads", ["artifact_id"], ["id"], ondelete="SET NULL")


def downgrade() -> None:
    op.drop_constraint("fk_scans_artifact_id", "scans", type_="foreignkey")
    op.drop_index("ix_scans_artifact_id", table_name="scans")
    op.drop_column("scans", "artifact_id")
    op.drop_table("artifact_uploads")
