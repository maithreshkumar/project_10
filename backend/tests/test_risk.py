from pathlib import Path

import pytest

from qrypta.discovery import DiscoveryEngine
from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose
from qrypta.intelligence.risk import assess_occurrence, calculate_priority, migration_priority, mosca, severity_band


def occurrence(family: str, purpose: SecurityPurpose, variant: str | None = None, primitive: str = "PUBLIC_KEY", **metadata) -> CryptoOccurrence:
    return CryptoOccurrence(family, variant, primitive, None, purpose, EvidenceClass.CONFIRMED_USAGE, 97, Evidence("a.py", 1, 1, "call()", "TEST"), metadata=metadata)


def test_priority_formula_and_boundaries() -> None:
    assert migration_priority(100, 80, 60, 50) == (79, "VERY_HIGH")
    assert migration_priority(100, 100, 100, 100) == (100, "CRITICAL")
    assert migration_priority(75, 75, 75, 75) == (75, "VERY_HIGH")
    assert migration_priority(24, 24, 24, 24) == (24, "LOW")
    with pytest.raises(ValueError):
        migration_priority(101, 0, 0, 0)
    for score, label in ((24,"LOW"),(25,"MEDIUM"),(49,"MEDIUM"),(50,"HIGH"),(74,"HIGH"),(75,"VERY_HIGH"),(89,"VERY_HIGH"),(90,"CRITICAL")):
        assert severity_band(score) == label


@pytest.mark.parametrize(("raw", "expected", "severity"), ((74.4, 74, "HIGH"), (74.5, 75, "VERY_HIGH"), (74.6, 75, "VERY_HIGH"), (89.5, 90, "CRITICAL"), (24.5, 25, "MEDIUM")))
def test_priority_uses_round_half_up(raw: float, expected: int, severity: str) -> None:
    measured_raw, display, band = calculate_priority(raw, raw, raw, raw)
    assert measured_raw == raw
    assert (display, band) == (expected, severity)


def test_mosca_uses_strict_greater_than() -> None:
    assert mosca(6, 5, 11).exposed is False
    assert mosca(7, 5, 11).exposed is True


def test_hndl_is_not_applied_to_signatures() -> None:
    signing = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE))
    exchange = assess_occurrence(occurrence("RSA", SecurityPurpose.KEY_ESTABLISHMENT))
    long_lived_exchange = assess_occurrence(occurrence("RSA", SecurityPurpose.KEY_ESTABLISHMENT, data_lifetime_years=10, migration_time_years=4, quantum_threat_horizon_years=8))
    assert signing.hndl_applicable is False
    assert signing.risk_type == "FUTURE_SIGNATURE_FORGERY"
    assert "ML-KEM" not in signing.recommendations
    assert exchange.hndl_applicable is False
    assert any("ML-KEM" in candidate for candidate in exchange.recommendations)
    assert exchange.hndl_status == "INSUFFICIENT_CONTEXT"
    assert long_lived_exchange.hndl_applicable is True
    assert long_lived_exchange.risk_type == "HNDL_EXPOSURE"


def test_unknown_rsa_hndl_is_undetermined_and_recommendation_requires_review() -> None:
    result = assess_occurrence(occurrence("RSA", SecurityPurpose.UNKNOWN))
    assert result.hndl_status == "UNDETERMINED"
    assert result.review_required is True
    assert result.recommendations == ()
    assert "purpose" in result.hndl_reason


def test_safe_symmetric_and_hash_inventory_do_not_become_findings() -> None:
    aes = assess_occurrence(occurrence("AES", SecurityPurpose.SYMMETRIC_ENCRYPTION, "AES-256-GCM", "AEAD"))
    sha = assess_occurrence(occurrence("SHA", SecurityPurpose.HASHING, "SHA-256", "HASH"))
    assert aes.is_finding is False
    assert sha.is_finding is False
    assert aes.risk_type == sha.risk_type == "INVENTORY_ONLY"
    assert aes.technical_exposure == sha.technical_exposure == 0


def test_classical_weaknesses_are_not_labeled_quantum_exposure() -> None:
    ecb = assess_occurrence(occurrence("AES", SecurityPurpose.SYMMETRIC_ENCRYPTION, "AES-ECB", "BLOCK_CIPHER"))
    sha1 = assess_occurrence(occurrence("SHA", SecurityPurpose.DATA_INTEGRITY, "SHA-1", "HASH"))
    assert ecb.risk_type == "CLASSICAL_CRYPTOGRAPHIC_WEAKNESS"
    assert sha1.risk_type == "DEPRECATED_CLASSICAL_WEAKNESS"
    assert ecb.classical_status == "INSECURE_MODE"
    assert sha1.classical_status == "DEPRECATED_COLLISION_BROKEN"
    assert ecb.quantum_status.value == sha1.quantum_status.value == "QUANTUM_AFFECTED"
    assert ecb.is_finding is sha1.is_finding is True
    assert "ECB leaks plaintext structure" in ecb.hndl_reason


def test_non_algorithm_assets_are_inventory_only() -> None:
    for primitive in ("PROTOCOL_VERSION", "MIGRATION_BLOCKER", "CRYPTO_PROVIDER", "RANDOM"):
        assessment = assess_occurrence(occurrence("UNKNOWN", SecurityPurpose.UNKNOWN, primitive=primitive))
        assert assessment.is_finding is False


def test_purpose_controls_public_key_risk_and_recommendations() -> None:
    signing = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, "RSA-SHA256", "SIGNATURE"))
    encryption = assess_occurrence(occurrence("RSA", SecurityPurpose.PUBLIC_KEY_ENCRYPTION, "RSA-PKCS1-v1_5"))
    certificate = assess_occurrence(occurrence("RSA", SecurityPurpose.CERTIFICATE_AUTHENTICATION, "RSA-2048"))
    assert signing.risk_type == "FUTURE_SIGNATURE_FORGERY"
    assert signing.hndl_status == "NOT_APPLICABLE"
    assert encryption.risk_type == "FUTURE_CONFIDENTIALITY_BREAK"
    assert encryption.hndl_status == "INSUFFICIENT_CONTEXT"
    assert any("KEM-DEM" in candidate.reason for candidate in encryption.recommendation_candidates)
    assert encryption.classical_status == "LEGACY_PADDING_CONDITIONAL"
    assert certificate.risk_type == "FUTURE_AUTHENTICATION_FORGERY"


def test_elliptic_curve_and_pqc_classification() -> None:
    ecdsa = assess_occurrence(occurrence("ECDSA", SecurityPurpose.DIGITAL_SIGNATURE, "ECDSA-P256-SHA256", "SIGNATURE"))
    ecdh = assess_occurrence(occurrence("ECDH", SecurityPurpose.KEY_ESTABLISHMENT))
    assert ecdsa.risk_type == "FUTURE_SIGNATURE_FORGERY"
    assert ecdh.risk_type == "FUTURE_CONFIDENTIALITY_BREAK"
    for family, variant in (("ML-KEM","ML-KEM-768"),("ML-DSA","ML-DSA-65"),("SLH-DSA","SLH-DSA-SHA2-128s")):
        result = assess_occurrence(occurrence(family, SecurityPurpose.KEY_ESTABLISHMENT if family == "ML-KEM" else SecurityPurpose.DIGITAL_SIGNATURE, variant))
        assert result.quantum_status.value == "POST_QUANTUM"
        assert result.is_finding is False


def test_rsa_1024_is_mixed_and_scores_above_rsa_2048_with_same_context() -> None:
    weak = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, "RSA-1024"))
    normal = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, "RSA-2048"))
    assert weak.risk_family == "MIXED_CLASSICAL_QUANTUM"
    assert weak.classical_status == "INSECURE_KEY_SIZE"
    assert weak.priority is not None and normal.priority is not None and weak.priority > normal.priority
    assert weak.raw_score == 74.7
    assert weak.priority == 75
    assert weak.severity == "VERY_HIGH"


def test_exposure_is_neutral_without_deployment_context() -> None:
    confirmed = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE))
    internal = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, internal_only=True))
    public = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, internet_facing=True))
    assert confirmed.exposure == 50
    assert internal.exposure == 30
    assert public.exposure == 75
    assert "deployment context is unavailable" in confirmed.context_assumptions[-1]


def test_certificate_signature_has_pki_specific_semantics() -> None:
    result = assess_occurrence(occurrence("RSA", SecurityPurpose.CERTIFICATE_SIGNATURE, "RSA-SHA256", "CERTIFICATE_SIGNATURE"))
    assert result.risk_type == "FUTURE_CERTIFICATE_FORGERY"
    assert result.hndl_status == "NOT_APPLICABLE"
    assert result.recommendation_candidates[0].purpose_match == "CERTIFICATE_SIGNATURE"


def test_unknown_crypto_requires_review_without_fabricated_score() -> None:
    result = assess_occurrence(occurrence("PROPRIETARY", SecurityPurpose.UNKNOWN, "ACME-CIPHER"))
    assert result.risk_family == "REVIEW_REQUIRED"
    assert result.risk_type == "UNASSESSED"
    assert result.priority is None
    assert result.review_required is True


def test_confidence_does_not_change_technical_impact() -> None:
    low_confidence = CryptoOccurrence("RSA", "RSA-SHA256", "SIGNATURE", "SIGN", SecurityPurpose.DIGITAL_SIGNATURE, EvidenceClass.CONFIRMED_USAGE, 71, Evidence("wrapper.py", 4, 4, "sign()", "WRAPPER"))
    result = assess_occurrence(low_confidence)
    assert result.technical_exposure == 100
    assert result.review_required is True


def test_cnsa_profile_is_parameter_specific_without_changing_general_default() -> None:
    general = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, "RSA-SHA256", "SIGNATURE"))
    cnsa = assess_occurrence(occurrence("RSA", SecurityPurpose.DIGITAL_SIGNATURE, "RSA-SHA256", "SIGNATURE", organization_policy="CNSA_2_0"))
    assert general.recommendations[0] == "ML-DSA-65"
    assert cnsa.recommendations == ("ML-DSA-87",)
    assert cnsa.recommendation_candidates[0].policy_status == "APPROVED_BY_PROFILE"


def test_python_ast_resolves_import_alias(tmp_path: Path) -> None:
    source = tmp_path / "service.py"
    source.write_text("import hashlib as h\ndigest = h.sha1(b'data')\n", encoding="utf-8")
    result = DiscoveryEngine().scan_directory(tmp_path)
    assert result.occurrences[0].algorithm_variant == "SHA-1"
    assert result.occurrences[0].evidence.start_line == 2


def test_sha1_generic_hashing_and_integrity_context_are_distinct(tmp_path: Path) -> None:
    generic = tmp_path / "generic.py"
    generic.write_text("import hashlib\ndigest = hashlib.sha1(b'data')\n", encoding="utf-8")
    integrity = tmp_path / "integrity.py"
    integrity.write_text("import hashlib\nexpected_digest = 'x'\nchecksum = hashlib.sha1(b'data')\n", encoding="utf-8")
    result = DiscoveryEngine().scan_directory(tmp_path)
    purposes = {item.evidence.source_file: item.purpose for item in result.occurrences}
    assert purposes["generic.py"] == SecurityPurpose.HASHING
    assert purposes["integrity.py"] == SecurityPurpose.DATA_INTEGRITY


def test_python_ast_detects_cryptography_sha1_and_ecb(tmp_path: Path) -> None:
    source = tmp_path / "legacy.py"
    source.write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.ciphers import modes\n"
        "digest = hashes.SHA1()\n"
        "mode = modes.ECB()\n",
        encoding="utf-8",
    )
    result = DiscoveryEngine().scan_directory(tmp_path)
    variants = {occurrence.algorithm_variant for occurrence in result.occurrences}
    assert {"SHA-1", "AES-ECB"} <= variants


def test_python_ast_extracts_rsa_and_aes_key_sizes(tmp_path: Path) -> None:
    source = tmp_path / "key_sizes.py"
    source.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "symmetric_key = AESGCM.generate_key(bit_length=256)\n",
        encoding="utf-8",
    )
    result = DiscoveryEngine().scan_directory(tmp_path)
    variants = {occurrence.algorithm_variant for occurrence in result.occurrences}
    assert {"RSA-1024", "AES-256-GCM"} <= variants
