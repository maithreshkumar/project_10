from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose


@dataclass(frozen=True, slots=True)
class SourceRule:
    rule_id: str
    suffixes: frozenset[str]
    pattern: re.Pattern[str]
    family: str
    variant: str | None
    primitive: str
    purpose: SecurityPurpose
    operation: str
    confidence: int = 95


def _rule(rule_id: str, suffixes: tuple[str, ...], pattern: str, family: str, variant: str | None, primitive: str, purpose: SecurityPurpose, operation: str, confidence: int = 95) -> SourceRule:
    return SourceRule(rule_id, frozenset(suffixes), re.compile(pattern, re.IGNORECASE), family, variant, primitive, purpose, operation, confidence)


SOURCE_RULES = (
    _rule("JS-CREATE-SIGN-RSA", (".js", ".jsx", ".ts", ".tsx"), r"createSign\s*\(\s*['\"](?:RSA[-_]?SHA256|SHA256WITHRSA)['\"]", "RSA", "RSA-SHA256", "SIGNATURE", SecurityPurpose.DIGITAL_SIGNATURE, "SIGN"),
    _rule("JS-AES-GCM", (".js", ".jsx", ".ts", ".tsx"), r"createCipheriv\s*\(\s*['\"]aes-256-gcm['\"]", "AES", "AES-256-GCM", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    _rule("JS-CSPRNG", (".js", ".jsx", ".ts", ".tsx"), r"\brandomBytes\s*\(", "CSPRNG", None, "RANDOM", SecurityPurpose.RANDOM_GENERATION, "GENERATE", 98),
    _rule("JAVA-RSA-CIPHER", (".java",), r"Cipher\.getInstance\s*\(\s*['\"]RSA/", "RSA", "RSA-PKCS1-v1_5", "PUBLIC_KEY_ENCRYPTION", SecurityPurpose.PUBLIC_KEY_ENCRYPTION, "ENCRYPT_DECRYPT"),
    _rule("JAVA-RSA-SIGNATURE", (".java",), r"Signature\.getInstance\s*\(\s*['\"]SHA256withRSA['\"]", "RSA", "RSA-SHA256", "SIGNATURE", SecurityPurpose.DIGITAL_SIGNATURE, "SIGN_VERIFY"),
    _rule("JAVA-AES-GCM", (".java",), r"Cipher\.getInstance\s*\(\s*['\"]AES/GCM/NoPadding['\"]", "AES", "AES-GCM", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    _rule("GO-AES-GCM", (".go",), r"\bcipher\.NewGCM\s*\(", "AES", "AES-GCM", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    _rule("GO-SHA256", (".go",), r"\bsha256\.Sum256\s*\(", "SHA", "SHA-256", "HASH", SecurityPurpose.HASHING, "DIGEST", 96),
    _rule("RUST-SHA256", (".rs",), r"\bSha256::new\s*\(", "SHA", "SHA-256", "HASH", SecurityPurpose.HASHING, "DIGEST", 96),
    _rule("OPENSSL-AES-GCM", (".c", ".cc", ".cpp", ".h", ".hpp"), r"\bEVP_aes_256_gcm\s*\(", "AES", "AES-256-GCM", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    _rule("OPENSSL-SHA1", (".c", ".cc", ".cpp", ".h", ".hpp"), r"\bEVP_sha1\s*\(", "SHA", "SHA-1", "HASH", SecurityPurpose.HASHING, "DIGEST"),
    _rule("OPENSSL-RSA", (".c", ".cc", ".cpp", ".h", ".hpp"), r"\bEVP_PKEY_RSA\b", "RSA", None, "PUBLIC_KEY", SecurityPurpose.UNKNOWN, "KEY_OPERATION"),
    _rule("CS-RSA", (".cs",), r"\bRSA\.Create\s*\(", "RSA", None, "PUBLIC_KEY", SecurityPurpose.UNKNOWN, "KEY_OPERATION"),
    _rule("CS-AES", (".cs",), r"\bAes\.Create\s*\(", "AES", None, "BLOCK_CIPHER", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
)


def scan_source(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        source = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    suffix = path.suffix.lower()
    occurrences: list[CryptoOccurrence] = []
    for number, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for rule in SOURCE_RULES:
            if suffix in rule.suffixes and rule.pattern.search(line):
                is_javascript = suffix in {".js", ".jsx", ".ts", ".tsx"}
                metadata = {"api": "crypto.randomBytes"} if rule.primitive == "RANDOM" and is_javascript else {}
                variant = rule.variant
                key_size = None
                if rule.rule_id == "JAVA-AES-GCM":
                    # GCM identifies the mode, not the caller-provided key length.
                    # Upgrade only when a 32-byte/256-bit key is statically explicit.
                    if re.search(r"(?:new\s+byte\s*\[\s*32\s*\]|KeyGenerator\.init\s*\(\s*256\s*\))", source):
                        variant, key_size = "AES-256-GCM", 256
                occurrences.append(CryptoOccurrence(
                    algorithm_family=rule.family, algorithm_variant=variant, primitive=rule.primitive,
                    operation=rule.operation, purpose=rule.purpose, evidence_class=EvidenceClass.CONFIRMED_USAGE,
                    confidence=rule.confidence, evidence=Evidence(relative_name, number, number, stripped[:500], rule.rule_id),
                    provider="Node.js crypto" if is_javascript else None,
                    library="node:crypto" if is_javascript else None,
                    key_size=key_size, mode="GCM" if rule.rule_id == "JAVA-AES-GCM" else None,
                    metadata=metadata,
                ))
    return occurrences, []


def scan_sql(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        source = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    occurrences: list[CryptoOccurrence] = []
    pattern = re.compile(r"\b(signature|certificate(?:_der)?)\s+VARBINARY\s*\(\s*(\d+)\s*\)", re.IGNORECASE)
    for number, line in enumerate(source.splitlines(), 1):
        match = pattern.search(line)
        if not match:
            continue
        purpose = SecurityPurpose.DIGITAL_SIGNATURE if match.group(1).lower() == "signature" else SecurityPurpose.CERTIFICATE_AUTHENTICATION
        occurrences.append(CryptoOccurrence(
            algorithm_family="SCHEMA_CONSTRAINT", algorithm_variant=None, primitive="MIGRATION_BLOCKER",
            operation="STORE", purpose=purpose, evidence_class=EvidenceClass.CONFIGURED, confidence=92,
            evidence=Evidence(relative_name, number, number, line.strip()[:500], "SQL-CRYPTO-FIXED-SCHEMA"),
            metadata={"column": match.group(1), "size_bytes": int(match.group(2)), "constraint": f"VARBINARY({match.group(2)})"},
        ))
    return occurrences, []


def scan_binary(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        raw = path.read_bytes()[:8 * 1024 * 1024]
    except OSError as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    if b"\x00" not in raw:
        return [], []
    markers = (
        (b"EVP_aes_256_gcm", "AES", "AES-256-GCM", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION),
        (b"EVP_sha1", "SHA", "SHA-1", "HASH", SecurityPurpose.HASHING),
        (b"libcrypto", "PROVIDER", None, "CRYPTO_PROVIDER", SecurityPurpose.UNKNOWN),
    )
    occurrences: list[CryptoOccurrence] = []
    for marker, family, variant, primitive, purpose in markers:
        if marker in raw:
            occurrences.append(CryptoOccurrence(
                algorithm_family=family, algorithm_variant=variant, primitive=primitive, operation=None,
                purpose=purpose, confidence=94,
                evidence=Evidence(relative_name, 1, 1, f"Binary symbol/import: {marker.decode('ascii')}", "BINARY-CRYPTO-SYMBOL"),
                evidence_class=EvidenceClass.CAPABILITY if primitive == "CRYPTO_PROVIDER" else EvidenceClass.CONFIRMED_USAGE,
                provider="OpenSSL/libcrypto" if primitive == "CRYPTO_PROVIDER" else None,
                metadata={"binary_scanned_without_execution": True},
            ))
    return occurrences, []
