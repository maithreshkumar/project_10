import json

import pytest

from qrypta.discovery.structured import scan_config
from qrypta.discovery.source_code import scan_source
from qrypta.intelligence import assess_occurrence


@pytest.mark.parametrize(("observed", "family", "canonical", "purpose", "status"), [
    ("Kyber512", "ML-KEM", "ML-KEM-512", "KEY_ESTABLISHMENT", "STANDARDIZED"),
    ("CRYSTALS-Kyber768", "ML-KEM", "ML-KEM-768", "KEY_ESTABLISHMENT", "STANDARDIZED"),
    ("ML_KEM_1024", "ML-KEM", "ML-KEM-1024", "KEY_ESTABLISHMENT", "STANDARDIZED"),
    ("Dilithium2", "ML-DSA", "ML-DSA-44", "DIGITAL_SIGNATURE", "STANDARDIZED"),
    ("CRYSTALS-Dilithium3", "ML-DSA", "ML-DSA-65", "DIGITAL_SIGNATURE", "STANDARDIZED"),
    ("Dilithium5", "ML-DSA", "ML-DSA-87", "DIGITAL_SIGNATURE", "STANDARDIZED"),
    ("SPHINCS+-SHA2-128s", "SLH-DSA", "SLH-DSA-SHA2-128s", "DIGITAL_SIGNATURE", "STANDARDIZED"),
    ("Falcon-512", "FN-DSA", "FN-DSA-512", "DIGITAL_SIGNATURE", "IN_DEVELOPMENT"),
    ("HQC-192", "HQC", "HQC-192", "KEY_ESTABLISHMENT", "SELECTED_FOR_STANDARDIZATION"),
    ("Ascon-AEAD128", "ASCON", "Ascon-AEAD128", "SYMMETRIC_ENCRYPTION", "STANDARDIZED"),
    ("Ascon-Hash256", "ASCON", "Ascon-Hash256", "HASHING", "STANDARDIZED"),
    ("Ascon-XOF128", "ASCON", "Ascon-XOF128", "HASHING", "STANDARDIZED"),
    ("Ascon-CXOF128", "ASCON", "Ascon-CXOF128", "HASHING", "STANDARDIZED"),
])
def test_standards_alias_catalogue(tmp_path, observed, family, canonical, purpose, status):
    config = tmp_path / "crypto.yaml"
    config.write_text(f"crypto:\n  preferred_algorithm: {observed}\n", encoding="utf-8")
    items, errors = scan_config(config, config.name)
    assert errors == []
    assert len(items) == 1
    item = items[0]
    assert (item.algorithm_family, item.algorithm_variant, item.purpose.value) == (family, canonical, purpose)
    assert item.metadata["observed_name"] == observed
    assert item.metadata["standards_status"] == status
    assessment = assess_occurrence(item)
    assert assessment.is_finding is False


@pytest.mark.parametrize(("group", "classical", "pqc"), [
    ("X25519MLKEM768", "X25519", "ML-KEM-768"),
    ("SecP256r1MLKEM768", "secp256r1", "ML-KEM-768"),
    ("SecP384r1MLKEM1024", "secp384r1", "ML-KEM-1024"),
])
def test_tls_hybrid_groups_are_not_dual_stack(tmp_path, group, classical, pqc):
    config = tmp_path / "tls.yaml"
    config.write_text(f"tls:\n  group: {group}\n", encoding="utf-8")
    item = scan_config(config, config.name)[0][0]
    assert item.primitive == "HYBRID_KEY_AGREEMENT"
    assert item.metadata["transition_type"] == "HYBRID"
    assert item.metadata["classical_component"] == classical
    assert item.metadata["pqc_component"] == pqc
    assert item.metadata["protocol"] == "TLS 1.3"
    assert "migration_state" not in item.metadata


def test_generic_sphincs_lineage_does_not_claim_standardized_parameter_set(tmp_path):
    config = tmp_path / "crypto.yaml"
    config.write_text("preferred_signature: SPHINCS+\n", encoding="utf-8")
    item = scan_config(config, config.name)[0][0]
    assert item.algorithm_variant == "SLH-DSA"
    assert item.metadata["standards_status"] == "UNDER_EVALUATION"


def test_tls_cipher_suite_is_atomic_and_not_a_migration_target(tmp_path):
    config = tmp_path / "tls.yaml"
    config.write_text("tls:\n  preferred_cipher: TLS_AES_256_GCM_SHA384\n", encoding="utf-8")
    items, _ = scan_config(config, config.name)
    assert len(items) == 1
    item = items[0]
    assert item.primitive == "CIPHER_SUITE"
    assert item.algorithm_variant == "TLS_AES_256_GCM_SHA384"
    assert item.metadata["configuration_context"] == "TLS_CONFIGURATION"
    assert item.metadata["components"] == ["AES-256-GCM", "SHA-384"]


def test_java_gcm_requires_proven_key_length(tmp_path):
    unknown = tmp_path / "Unknown.java"
    unknown.write_text('class Unknown { void f(byte[] key) { Cipher.getInstance("AES/GCM/NoPadding"); } }', encoding="utf-8")
    known = tmp_path / "Known.java"
    known.write_text('class Known { void f() { byte[] key = new byte[32]; Cipher.getInstance("AES/GCM/NoPadding"); } }', encoding="utf-8")
    assert scan_source(unknown, unknown.name)[0][0].algorithm_variant == "AES-GCM"
    proven = scan_source(known, known.name)[0][0]
    assert (proven.algorithm_variant, proven.key_size) == ("AES-256-GCM", 256)


def test_registry_is_versioned_and_profiles_are_separate():
    from importlib.resources import files
    kb = json.loads(files("qrypta.intelligence").joinpath("knowledge_base.json").read_text(encoding="utf-8"))
    assert kb["standards_registry_version"] == "2027.01"
    assert kb["recommendation_model_version"] == "2027.01"
    assert kb["policy_profiles"]["CNSA_2_0"]["required"] == ["ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA-384", "SHA-512"]
    assert kb["policy_profiles"]["BSI_HIGH_SECURITY"]["hybrid_required"] is True
