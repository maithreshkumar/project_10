from qrypta.discovery.source_code import scan_binary, scan_source, scan_sql


def test_javascript_and_java_crypto_calls_are_detected(tmp_path) -> None:
    javascript = tmp_path / "crypto.js"
    javascript.write_text('crypto.createSign("RSA-SHA256"); crypto.createCipheriv("aes-256-gcm", key, iv);', encoding="utf-8")
    java = tmp_path / "Crypto.java"
    java.write_text('Cipher.getInstance("RSA/ECB/PKCS1Padding"); Signature.getInstance("SHA256withRSA");', encoding="utf-8")

    js_items, js_errors = scan_source(javascript, javascript.name)
    java_items, java_errors = scan_source(java, java.name)

    assert js_errors == java_errors == []
    assert {item.algorithm_variant for item in js_items} == {"RSA-SHA256", "AES-256-GCM"}
    assert {item.algorithm_variant for item in java_items} == {"RSA-PKCS1-v1_5", "RSA-SHA256"}


def test_javascript_csprng_includes_concrete_api_and_provider(tmp_path) -> None:
    javascript = tmp_path / "random.js"
    javascript.write_text("const token = crypto.randomBytes(32);", encoding="utf-8")

    items, errors = scan_source(javascript, javascript.name)

    assert errors == []
    assert len(items) == 1
    assert items[0].primitive == "RANDOM"
    assert items[0].provider == "Node.js crypto"
    assert items[0].library == "node:crypto"
    assert items[0].metadata["api"] == "crypto.randomBytes"


def test_schema_and_binary_crypto_signals_are_detected(tmp_path) -> None:
    schema = tmp_path / "schema.sql"
    schema.write_text("signature VARBINARY(256) NOT NULL", encoding="utf-8")
    binary = tmp_path / "scanner-test"
    binary.write_bytes(b"\x7fELF\x00EVP_aes_256_gcm\x00EVP_sha1\x00libcrypto.so.3")

    schema_items, schema_errors = scan_sql(schema, schema.name)
    binary_items, binary_errors = scan_binary(binary, binary.name)

    assert schema_errors == binary_errors == []
    assert schema_items[0].primitive == "MIGRATION_BLOCKER"
    assert {item.primitive for item in binary_items} == {"AEAD", "HASH", "CRYPTO_PROVIDER"}
    provider = next(item for item in binary_items if item.primitive == "CRYPTO_PROVIDER")
    assert provider.algorithm_family == "PROVIDER"
    assert provider.provider == "OpenSSL/libcrypto"
