from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from qrypta.discovery.certificates import scan_certificate
from qrypta.intelligence import assess_occurrence


def test_pem_public_key_is_not_reported_as_invalid_certificate(tmp_path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_path = tmp_path / "service-public.pem"
    public_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    occurrences, errors = scan_certificate(public_path, public_path.name)

    assert errors == []
    assert len(occurrences) == 1
    assert occurrences[0].algorithm_family == "RSA"
    assert occurrences[0].algorithm_variant == "RSA-2048"
    assert occurrences[0].primitive == "PUBLIC_KEY_MATERIAL"
    assessment = assess_occurrence(occurrences[0])
    assert assessment.quantum_status.value == "QUANTUM_VULNERABLE"
    assert assessment.risk_type == "INVENTORY_ONLY"
    assert assessment.is_finding is False


def test_private_key_is_classified_from_public_metadata_without_storing_material(tmp_path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = tmp_path / "service-private.pem"
    private_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))

    occurrences, errors = scan_certificate(private_path, private_path.name)

    assert errors == []
    assert len(occurrences) == 1
    assert occurrences[0].algorithm_family == "RSA"
    assert occurrences[0].algorithm_variant == "RSA-2048"
    assert occurrences[0].key_size == 2048
    assert occurrences[0].metadata["raw_material_stored"] is False
