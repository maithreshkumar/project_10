from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from qrypta.domain import EvidenceClass, ScanState, SecurityPurpose, UploadStatus


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str | None = Field(default=None, max_length=2000)


class ProjectRead(ProjectCreate):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    created_at: datetime


class ScanCreate(BaseModel):
    project_id: str
    upload_id: str = Field(min_length=36, max_length=36)


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    state: ScanState
    progress_current: int
    progress_total: int
    stage_detail: str | None
    artifact_id: str | None
    created_at: datetime


class UploadCreate(BaseModel):
    project_id: str
    original_filename: str = Field(min_length=1, max_length=512)
    total_size: int = Field(gt=0)
    content_type: str | None = Field(default=None, max_length=255)


class UploadRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    scan_id: str | None
    original_filename: str
    sanitized_filename: str
    minio_bucket: str
    object_key: str
    total_size: int
    uploaded_size: int
    status: UploadStatus
    sha256: str | None
    error_detail: str | None
    created_at: datetime
    completed_at: datetime | None


class OccurrenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    algorithm_family: str
    algorithm_variant: str | None
    primitive: str
    operation: str | None
    purpose: SecurityPurpose
    evidence_class: EvidenceClass
    confidence: int
    source_file: str
    start_line: int
    end_line: int
    excerpt: str
    rule_id: str
    asset_type: str
    display_name: str
    evidence_count: int
    evidence_sources: list[dict]
    configuration_context: str | None
    migration_state: str | None
    standards_status: str | None
    standard: str | None
    observed_name: str | None
    standards_organization: str | None
    quantum_status: str | None
    classical_status: str | None


class PolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str | None = Field(default=None, max_length=2000)
    minimum_priority: int = Field(default=75, ge=0, le=100)
    blocked_algorithms: list[str] = Field(default_factory=list, max_length=100)


class PolicyRead(PolicyCreate):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    enabled: bool
    created_at: datetime
