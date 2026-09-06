from qrypta.discovery.correlation import correlate_occurrences
from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose


def item(line: int, variant: str = "RSA-SHA256") -> CryptoOccurrence:
    return CryptoOccurrence(
        "RSA", variant, "SIGNATURE", "SIGN", SecurityPurpose.DIGITAL_SIGNATURE,
        EvidenceClass.CONFIRMED_USAGE, 95,
        Evidence("auth.py", line, line, "sign()", "TEST-RSA"),
    )


def test_duplicate_observations_are_correlated_with_all_evidence() -> None:
    result = correlate_occurrences([item(10), item(20), item(20)])
    assert len(result) == 1
    assert result[0].metadata["evidence_count"] == 2
    assert len(result[0].metadata["evidence_sources"]) == 2


def test_generic_aes_gcm_is_suppressed_when_key_size_is_known() -> None:
    generic = CryptoOccurrence("AES", "AES-GCM", "AEAD", "ENCRYPT_DECRYPT", SecurityPurpose.SYMMETRIC_ENCRYPTION, EvidenceClass.CONFIRMED_USAGE, 95, Evidence("vault.py", 8, 8, "AESGCM(key)", "GENERIC"))
    specific = CryptoOccurrence("AES", "AES-256-GCM", "BLOCK_CIPHER", "ENCRYPT_DECRYPT", SecurityPurpose.SYMMETRIC_ENCRYPTION, EvidenceClass.CONFIRMED_USAGE, 95, Evidence("vault.py", 6, 6, "generate_key(256)", "SPECIFIC"))
    result = correlate_occurrences([generic, specific])
    assert [entry.algorithm_variant for entry in result] == ["AES-256-GCM"]


def test_signature_aliases_normalize_without_losing_observed_name() -> None:
    aliases = [item(10, "RS256"), item(10, "SHA256withRSA"), item(10, "sha256WithRSAEncryption")]
    result = correlate_occurrences(aliases)
    assert len(result) == 1
    assert result[0].algorithm_variant == "RSA-SHA256"
    assert result[0].metadata["observed_name"] in {"RS256", "SHA256withRSA", "sha256WithRSAEncryption"}
    assert result[0].metadata["finding_fingerprint"]


def test_same_algorithm_in_distinct_files_remains_distinct() -> None:
    first = item(10)
    second = CryptoOccurrence(first.algorithm_family, first.algorithm_variant, first.primitive, first.operation, first.purpose, first.evidence_class, first.confidence, Evidence("service.py", 10, 10, "sign()", "TEST-RSA"))
    assert len(correlate_occurrences([first, second])) == 2


def test_certificate_signature_is_not_grouped_with_application_signature() -> None:
    jwt = item(10)
    certificate = CryptoOccurrence("RSA", "sha256WithRSAEncryption", "CERTIFICATE_SIGNATURE", "VERIFY", SecurityPurpose.CERTIFICATE_SIGNATURE, EvidenceClass.CONFIRMED_USAGE, 100, Evidence("server.pem", 1, 1, "X.509 signature", "CERT-SIGNATURE"), metadata={"context": "X509_CERTIFICATE_SIGNATURE"})
    result = correlate_occurrences([jwt, certificate])
    assert len(result) == 2
    assert {entry.purpose for entry in result} == {SecurityPurpose.DIGITAL_SIGNATURE, SecurityPurpose.CERTIFICATE_SIGNATURE}


def test_openssl_provider_aliases_correlate_to_one_identity() -> None:
    first = CryptoOccurrence("PROVIDER", None, "CRYPTO_PROVIDER", None, SecurityPurpose.UNKNOWN, EvidenceClass.CAPABILITY, 70, Evidence("a.bin", 1, 1, "OpenSSL", "PROVIDER"), provider="OpenSSL")
    second = CryptoOccurrence("PROVIDER", None, "CRYPTO_PROVIDER", None, SecurityPurpose.UNKNOWN, EvidenceClass.CAPABILITY, 70, Evidence("b.bin", 1, 1, "libcrypto", "PROVIDER"), provider="OpenSSL/libcrypto")
    result = correlate_occurrences([first, second])
    assert len(result) == 1
    assert result[0].provider == "OpenSSL"
    assert result[0].metadata["evidence_count"] == 2
