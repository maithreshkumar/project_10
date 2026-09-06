from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ScanState(StrEnum):
    QUEUED = "QUEUED"
    INGESTING = "INGESTING"
    DISCOVERING = "DISCOVERING"
    ANALYZING = "ANALYZING"
    CORRELATING = "CORRELATING"
    RISK_ASSESSMENT = "RISK_ASSESSMENT"
    MIGRATION_ANALYSIS = "MIGRATION_ANALYSIS"
    FINALIZING = "FINALIZING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class UploadStatus(StrEnum):
    PENDING = "PENDING"
    UPLOADING = "UPLOADING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class EvidenceClass(StrEnum):
    CAPABILITY = "CAPABILITY"
    CONFIGURED = "CONFIGURED"
    INDIRECT_USAGE = "INDIRECT_USAGE"
    CONFIRMED_USAGE = "CONFIRMED_USAGE"


class SecurityPurpose(StrEnum):
    DIGITAL_SIGNATURE = "DIGITAL_SIGNATURE"
    KEY_ESTABLISHMENT = "KEY_ESTABLISHMENT"
    PUBLIC_KEY_ENCRYPTION = "PUBLIC_KEY_ENCRYPTION"
    SYMMETRIC_ENCRYPTION = "SYMMETRIC_ENCRYPTION"
    MESSAGE_AUTHENTICATION = "MESSAGE_AUTHENTICATION"
    HASHING = "HASHING"
    PASSWORD_HASHING = "PASSWORD_HASHING"
    KEY_DERIVATION = "KEY_DERIVATION"
    RANDOM_GENERATION = "RANDOM_GENERATION"
    CERTIFICATE_AUTHENTICATION = "CERTIFICATE_AUTHENTICATION"
    CERTIFICATE_SIGNATURE = "CERTIFICATE_SIGNATURE"
    TLS_KEY_ESTABLISHMENT = "TLS_KEY_ESTABLISHMENT"
    TRANSPORT_SECURITY = "TRANSPORT_SECURITY"
    DATA_INTEGRITY = "DATA_INTEGRITY"
    UNKNOWN = "UNKNOWN"


class QuantumStatus(StrEnum):
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    QUANTUM_AFFECTED = "QUANTUM_AFFECTED"
    POST_QUANTUM = "POST_QUANTUM"
    TRANSITIONAL = "TRANSITIONAL"
    DEPRECATED = "DEPRECATED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class Evidence:
    source_file: str
    start_line: int
    end_line: int
    excerpt: str
    rule_id: str
    rule_version: str = "1.0.0"


@dataclass(frozen=True, slots=True)
class CryptoOccurrence:
    algorithm_family: str
    algorithm_variant: str | None
    primitive: str
    operation: str | None
    purpose: SecurityPurpose
    evidence_class: EvidenceClass
    confidence: int
    evidence: Evidence
    provider: str | None = None
    library: str | None = None
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    digest: str | None = None
    protocol: str | None = None
    metadata: dict[str, object] = field(default_factory=dict)
