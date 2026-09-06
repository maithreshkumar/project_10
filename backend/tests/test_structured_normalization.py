import json

from qrypta.discovery.structured import scan_config
from qrypta.intelligence import assess_occurrence


def test_expected_result_manifest_is_not_crypto_usage(tmp_path) -> None:
    manifest = tmp_path / "EXPECTED_RESULTS.json"
    manifest.write_text(json.dumps({"must_detect": [{"algorithm": "RSA-2048"}], "must_not_confirm": []}), encoding="utf-8")
    items, errors = scan_config(manifest, manifest.name)
    assert errors == []
    assert items == []


def test_tls_version_is_a_protocol_and_cipher_suite_is_atomic(tmp_path) -> None:
    config = tmp_path / "application.yaml"
    config.write_text("minimum-version: TLS1.2\npreferred-cipher: TLS_AES_256_GCM_SHA384\n", encoding="utf-8")
    items, errors = scan_config(config, config.name)
    assert errors == []
    protocol = next(item for item in items if item.algorithm_family == "PROTOCOL")
    cipher = next(item for item in items if item.algorithm_family == "TLS_CIPHER_SUITE")
    assert protocol.primitive == "PROTOCOL_VERSION"
    assert protocol.algorithm_variant == "TLSv1.2"
    assert protocol.purpose.value == "TRANSPORT_SECURITY"
    assert cipher.algorithm_variant == "TLS_AES_256_GCM_SHA384"
    assert cipher.primitive == "CIPHER_SUITE"
    assert cipher.metadata["configuration_context"] == "TLS_CONFIGURATION"


def test_policy_match_values_are_not_reported_as_configured_usage(tmp_path) -> None:
    policy = tmp_path / "crypto-policy.yaml"
    policy.write_text("rules:\n  - id: reject-sha1\n    match:\n      algorithm: SHA-1\n    action: FAIL\n", encoding="utf-8")
    items, errors = scan_config(policy, policy.name)
    assert errors == []
    assert items == []


def test_readme_crypto_names_are_not_confirmed_usage(tmp_path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text("This system discusses RSA, SHA-1, AES-ECB, and ML-DSA.", encoding="utf-8")
    from qrypta.discovery import DiscoveryEngine
    result = DiscoveryEngine().scan_directory(tmp_path)
    assert result.occurrences == []


def test_pqc_transition_config_preserves_target_fallback_and_state(tmp_path) -> None:
    config = tmp_path / "transition.yaml"
    config.write_text(
        "migration:\n  state: DUAL_STACK\n  preferred_signature: ML-DSA-65\n  classical_fallback: RS256\n",
        encoding="utf-8",
    )
    items, errors = scan_config(config, config.name)
    assert errors == []
    by_variant = {item.algorithm_variant: item for item in items}
    assert set(by_variant) == {"ML-DSA-65", "RSA-SHA256"}
    pqc = by_variant["ML-DSA-65"]
    fallback = by_variant["RSA-SHA256"]
    assert pqc.purpose.value == "DIGITAL_SIGNATURE"
    assert pqc.evidence_class.value == "CONFIGURED"
    assert pqc.metadata["configuration_context"] == "MIGRATION_TARGET"
    assert pqc.metadata["migration_state"] == "DUAL_STACK"
    assert pqc.metadata["standard"] == "NIST FIPS 204"
    assert assess_occurrence(pqc).quantum_status.value == "POST_QUANTUM"
    assert assess_occurrence(pqc).is_finding is False
    assert fallback.metadata["configuration_context"] == "CLASSICAL_FALLBACK"
    assert fallback.metadata["migration_state"] == "DUAL_STACK"


def test_all_ml_dsa_parameter_sets_and_aliases_normalize(tmp_path) -> None:
    aliases = (("ML-DSA-44", "ML-DSA-44"), ("MLDSA65", "ML-DSA-65"), ("MLDSA-65", "ML-DSA-65"), ("ML_DSA_65", "ML-DSA-65"), ("ML-DSA-87", "ML-DSA-87"))
    for index, (observed, expected) in enumerate(aliases):
        config = tmp_path / f"alias-{index}.yaml"
        config.write_text(f"security:\n  preferred_signature: {observed}\n", encoding="utf-8")
        items, errors = scan_config(config, config.name)
        assert errors == []
        assert [item.algorithm_variant for item in items] == [expected]


def test_unrelated_preferred_signature_is_not_crypto(tmp_path) -> None:
    config = tmp_path / "unrelated.yaml"
    config.write_text("preferred_signature: something unrelated\n", encoding="utf-8")
    items, errors = scan_config(config, config.name)
    assert errors == []
    assert items == []


def test_recommendation_does_not_create_discovered_pqc_occurrence(tmp_path) -> None:
    config = tmp_path / "rsa.yaml"
    config.write_text("signature_algorithm: RS256\n", encoding="utf-8")
    items, _ = scan_config(config, config.name)
    assert [item.algorithm_variant for item in items] == ["RSA-SHA256"]
    assert "ML-DSA-65" in assess_occurrence(items[0]).recommendations
    assert all(item.algorithm_family != "ML-DSA" for item in items)
