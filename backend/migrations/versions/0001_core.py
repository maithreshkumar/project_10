"""Core tenant, project, scan, and occurrence tables."""

from alembic import op
import sqlalchemy as sa

revision = "0001_core"
down_revision = None
branch_labels = None
depends_on = None

scan_state = sa.Enum("QUEUED", "INGESTING", "DISCOVERING", "ANALYZING", "CORRELATING", "RISK_ASSESSMENT", "MIGRATION_ANALYSIS", "FINALIZING", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED", name="scanstate")
purpose = sa.Enum("DIGITAL_SIGNATURE", "KEY_ESTABLISHMENT", "PUBLIC_KEY_ENCRYPTION", "SYMMETRIC_ENCRYPTION", "MESSAGE_AUTHENTICATION", "HASHING", "PASSWORD_HASHING", "KEY_DERIVATION", "RANDOM_GENERATION", "CERTIFICATE_AUTHENTICATION", "TLS_KEY_ESTABLISHMENT", "DATA_INTEGRITY", "UNKNOWN", name="securitypurpose")
evidence_class = sa.Enum("CAPABILITY", "CONFIGURED", "INDIRECT_USAGE", "CONFIRMED_USAGE", name="evidenceclass")


def upgrade() -> None:
    op.create_table("organizations", sa.Column("id", sa.String(36), primary_key=True), sa.Column("name", sa.String(180), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("projects", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False), sa.Column("name", sa.String(180), nullable=False), sa.Column("description", sa.Text), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.UniqueConstraint("organization_id", "name", name="uq_project_org_name"))
    op.create_index("ix_projects_organization_id", "projects", ["organization_id"])
    op.create_table("scans", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False), sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False), sa.Column("state", scan_state, nullable=False), sa.Column("progress_current", sa.Integer, nullable=False, server_default="0"), sa.Column("progress_total", sa.Integer, nullable=False, server_default="0"), sa.Column("stage_detail", sa.String(255)), sa.Column("artifact_sha256", sa.String(64)), sa.Column("scanner_version", sa.String(32), nullable=False), sa.Column("rule_version", sa.String(32), nullable=False), sa.Column("cancelled_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_scan_tenant_project", "scans", ["organization_id", "project_id"])
    op.create_index("ix_scans_artifact_sha256", "scans", ["artifact_sha256"])
    op.create_index("ix_scans_organization_id", "scans", ["organization_id"])
    op.create_index("ix_scans_project_id", "scans", ["project_id"])
    op.create_table("crypto_occurrences", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False), sa.Column("scan_id", sa.String(36), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False), sa.Column("algorithm_family", sa.String(80), nullable=False), sa.Column("algorithm_variant", sa.String(120)), sa.Column("primitive", sa.String(80), nullable=False), sa.Column("operation", sa.String(80)), sa.Column("purpose", purpose, nullable=False), sa.Column("evidence_class", evidence_class, nullable=False), sa.Column("confidence", sa.Integer, nullable=False), sa.Column("source_file", sa.String(1024), nullable=False), sa.Column("start_line", sa.Integer, nullable=False), sa.Column("end_line", sa.Integer, nullable=False), sa.Column("excerpt", sa.Text, nullable=False), sa.Column("rule_id", sa.String(120), nullable=False), sa.Column("metadata_json", sa.JSON, nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_occurrence_tenant_scan", "crypto_occurrences", ["organization_id", "scan_id"])
    op.create_index("ix_crypto_occurrences_organization_id", "crypto_occurrences", ["organization_id"])
    op.create_index("ix_crypto_occurrences_scan_id", "crypto_occurrences", ["scan_id"])


def downgrade() -> None:
    op.drop_table("crypto_occurrences")
    op.drop_table("scans")
    op.drop_table("projects")
    op.drop_table("organizations")

