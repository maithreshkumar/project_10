from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, DateTime, Enum, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from qrypta.domain import EvidenceClass, ScanState, SecurityPurpose, UploadStatus


def uuid4() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC), nullable=False)


class Organization(Base, TimestampMixin):
    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(180), nullable=False)


class Project(Base, TimestampMixin):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_project_org_name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    scans: Mapped[list[Scan]] = relationship(back_populates="project", cascade="all,delete-orphan")
    uploads: Mapped[list[ArtifactUpload]] = relationship(back_populates="project", cascade="all,delete-orphan")


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scan_tenant_project", "organization_id", "project_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    state: Mapped[ScanState] = mapped_column(Enum(ScanState), default=ScanState.QUEUED, nullable=False)
    progress_current: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    progress_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stage_detail: Mapped[str | None] = mapped_column(String(255))
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    scanner_version: Mapped[str] = mapped_column(String(32), default="0.1.0", nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), default="2026.09", nullable=False)
    artifact_id: Mapped[str | None] = mapped_column(ForeignKey("artifact_uploads.id", ondelete="SET NULL"), unique=True, index=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    project: Mapped[Project] = relationship(back_populates="scans")
    occurrences: Mapped[list[Occurrence]] = relationship(back_populates="scan", cascade="all,delete-orphan")
    artifact: Mapped[ArtifactUpload | None] = relationship(back_populates="scan", foreign_keys=[artifact_id])


class ArtifactUpload(Base, TimestampMixin):
    __tablename__ = "artifact_uploads"
    __table_args__ = (Index("ix_artifact_upload_tenant_project", "organization_id", "project_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), unique=True, index=True)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    sanitized_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    minio_bucket: Mapped[str] = mapped_column(String(255), nullable=False)
    object_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    content_type: Mapped[str | None] = mapped_column(String(255))
    total_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    uploaded_size: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    status: Mapped[UploadStatus] = mapped_column(Enum(UploadStatus), default=UploadStatus.PENDING, nullable=False, index=True)
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    error_detail: Mapped[str | None] = mapped_column(String(255))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    project: Mapped[Project] = relationship(back_populates="uploads")
    scan: Mapped[Scan | None] = relationship(back_populates="artifact", foreign_keys="Scan.artifact_id", uselist=False)


class Occurrence(Base, TimestampMixin):
    __tablename__ = "crypto_occurrences"
    __table_args__ = (Index("ix_occurrence_tenant_scan", "organization_id", "scan_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    algorithm_family: Mapped[str] = mapped_column(String(80), nullable=False)
    algorithm_variant: Mapped[str | None] = mapped_column(String(120))
    primitive: Mapped[str] = mapped_column(String(80), nullable=False)
    operation: Mapped[str | None] = mapped_column(String(80))
    purpose: Mapped[SecurityPurpose] = mapped_column(Enum(SecurityPurpose), nullable=False)
    evidence_class: Mapped[EvidenceClass] = mapped_column(Enum(EvidenceClass), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    source_file: Mapped[str] = mapped_column(String(1024), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    scan: Mapped[Scan] = relationship(back_populates="occurrences")

    @property
    def asset_type(self) -> str:
        if self.primitive == "PROTOCOL_VERSION":
            return "PROTOCOL"
        if self.primitive == "CIPHER_SUITE":
            return "CIPHER_SUITE"
        if self.primitive == "HYBRID_KEY_AGREEMENT":
            return "HYBRID_KEY_AGREEMENT"
        if self.primitive == "MIGRATION_BLOCKER":
            return "MIGRATION_BLOCKER"
        if self.primitive == "CRYPTO_PROVIDER":
            return "PROVIDER"
        if self.primitive == "CRYPTO_LIBRARY":
            return "LIBRARY"
        if self.primitive in {"PRIVATE_KEY_MATERIAL", "PUBLIC_KEY_MATERIAL"}:
            return "KEY_MATERIAL"
        if self.primitive == "RANDOM":
            return "CRYPTO_FUNCTION"
        return "ALGORITHM"

    @property
    def display_name(self) -> str:
        metadata = self.metadata_json or {}
        if self.primitive == "MIGRATION_BLOCKER":
            return f"{metadata.get('constraint', 'Schema constraint')} — {metadata.get('column', 'field')}"
        if self.primitive == "CRYPTO_PROVIDER":
            return str(metadata.get("provider") or metadata.get("library") or "Crypto provider")
        if self.primitive == "CRYPTO_LIBRARY":
            return str(metadata.get("library") or "Crypto library")
        if self.primitive == "PRIVATE_KEY_MATERIAL":
            return f"{self.algorithm_variant} private key" if self.algorithm_variant else "Private key material"
        if self.primitive == "PUBLIC_KEY_MATERIAL":
            return self.algorithm_variant or "Public key material"
        if self.primitive == "RANDOM":
            api = metadata.get("api")
            return f"CSPRNG — {api}" if api else "CSPRNG"
        return self.algorithm_variant or self.algorithm_family

    @property
    def configuration_context(self) -> str | None:
        return (self.metadata_json or {}).get("configuration_context")

    @property
    def migration_state(self) -> str | None:
        return (self.metadata_json or {}).get("migration_state")

    @property
    def standards_status(self) -> str | None:
        return (self.metadata_json or {}).get("standards_status")

    @property
    def standard(self) -> str | None:
        return (self.metadata_json or {}).get("standard")

    @property
    def observed_name(self) -> str | None:
        return (self.metadata_json or {}).get("observed_name")

    @property
    def standards_organization(self) -> str | None:
        return (self.metadata_json or {}).get("standards_organization")

    @property
    def quantum_status(self) -> str | None:
        return ((self.metadata_json or {}).get("risk_assessment") or {}).get("quantum_status")

    @property
    def classical_status(self) -> str | None:
        return ((self.metadata_json or {}).get("risk_assessment") or {}).get("classical_status")

    @property
    def evidence_sources(self) -> list[dict]:
        metadata = self.metadata_json or {}
        return metadata.get("evidence_sources") or [{
            "source_file": self.source_file,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "excerpt": self.excerpt,
            "rule_id": self.rule_id,
        }]

    @property
    def evidence_count(self) -> int:
        return len(self.evidence_sources)


class Policy(Base, TimestampMixin):
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_policy_org_name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    minimum_priority: Mapped[int] = mapped_column(Integer, default=75, nullable=False)
    blocked_algorithms: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    target_type: Mapped[str] = mapped_column(String(80), nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False, index=True)
