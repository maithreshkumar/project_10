from __future__ import annotations

import hashlib
import re
from dataclasses import replace
from pathlib import PurePosixPath

from qrypta.domain import CryptoOccurrence, SecurityPurpose


def correlate_occurrences(items: list[CryptoOccurrence]) -> list[CryptoOccurrence]:
    """Collapse repeat observations while retaining every evidence location."""
    items = [_normalize_semantics(item) for item in items]
    specific_aes_gcm = {
        (item.evidence.source_file, item.purpose)
        for item in items
        if item.algorithm_family == "AES" and item.algorithm_variant == "AES-256-GCM"
    }
    specific_aes_lines = {
        (item.evidence.source_file, item.evidence.start_line, item.purpose)
        for item in items
        if item.algorithm_family == "AES" and item.algorithm_variant
    }
    source_names = {item.evidence.source_file for item in items}
    filtered = [
        item
        for item in items
        if not (
            item.algorithm_family == "AES"
            and (
                (item.algorithm_variant == "AES-GCM" and (item.evidence.source_file, item.purpose) in specific_aes_gcm)
                or (item.algorithm_variant is None and (item.evidence.source_file, item.evidence.start_line, item.purpose) in specific_aes_lines)
            )
        )
    ]

    correlated: dict[tuple, CryptoOccurrence] = {}
    evidence_by_key: dict[tuple, list[dict[str, str | int]]] = {}
    operations_by_key: dict[tuple, set[str]] = {}
    for item in filtered:
        source_file = _canonical_asset(item, source_names)
        key = (
            source_file,
            item.algorithm_family,
            item.algorithm_variant,
            item.primitive,
            item.purpose,
            item.provider,
            None if item.primitive == "CRYPTO_PROVIDER" else item.library,
            _context_identity(item),
        )
        evidence = {
            "source_file": item.evidence.source_file,
            "start_line": item.evidence.start_line,
            "end_line": item.evidence.end_line,
            "excerpt": item.evidence.excerpt,
            "rule_id": item.evidence.rule_id,
            "operation": item.operation or "",
        }
        if key not in correlated:
            correlated[key] = item
            evidence_by_key[key] = [evidence]
            operations_by_key[key] = {item.operation} if item.operation else set()
        elif evidence not in evidence_by_key[key]:
            evidence_by_key[key].append(evidence)
            if item.operation:
                operations_by_key[key].add(item.operation)
            if item.confidence > correlated[key].confidence:
                correlated[key] = item

    result: list[CryptoOccurrence] = []
    for key, item in correlated.items():
        metadata = dict(item.metadata)
        metadata["evidence_sources"] = evidence_by_key[key]
        metadata["evidence_count"] = len(evidence_by_key[key])
        fingerprint_material = "|".join(str(part) for part in key)
        metadata["finding_fingerprint"] = hashlib.sha256(fingerprint_material.encode("utf-8")).hexdigest()
        operations = operations_by_key[key]
        operation = "SIGN_VERIFY" if operations == {"SIGN", "VERIFY"} else item.operation
        result.append(replace(item, operation=operation, metadata=metadata))
    return result


def _normalize_semantics(item: CryptoOccurrence) -> CryptoOccurrence:
    if item.primitive == "CRYPTO_PROVIDER" and item.provider in {"OpenSSL", "OpenSSL/libcrypto"}:
        metadata = dict(item.metadata)
        metadata["observed_provider"] = item.provider
        item = replace(item, provider="OpenSSL", metadata=metadata)
    observed = item.algorithm_variant or item.algorithm_family
    compact = re.sub(r"[^A-Z0-9]", "", observed.upper())
    signature_aliases = {"RS256", "RSASHA256", "SHA256WITHRSA", "SHA256WITHRSAENCRYPTION"}
    if compact not in signature_aliases:
        return item
    metadata = dict(item.metadata)
    metadata["observed_name"] = observed
    metadata["signature_scheme"] = "RSASSA-PKCS1-v1_5"
    metadata["digest"] = "SHA-256"
    return replace(
        item, algorithm_family="RSA", algorithm_variant="RSA-SHA256", primitive="CERTIFICATE_SIGNATURE" if item.primitive == "CERTIFICATE_SIGNATURE" else "SIGNATURE",
        purpose=SecurityPurpose.CERTIFICATE_SIGNATURE if item.primitive == "CERTIFICATE_SIGNATURE" else SecurityPurpose.DIGITAL_SIGNATURE,
        digest="SHA-256", padding="PKCS1-v1_5", metadata=metadata,
    )


def _context_identity(item: CryptoOccurrence) -> str:
    if item.primitive == "CRYPTO_PROVIDER":
        return str(item.provider or item.algorithm_variant or "provider").lower()
    metadata = item.metadata
    explicit = metadata.get("symbol") or metadata.get("api") or metadata.get("context")
    if explicit:
        return str(explicit).lower()
    excerpt = re.sub(r"\s+", " ", item.evidence.excerpt.strip().lower())
    excerpt = re.sub(r"\b\d+\b", "#", excerpt)
    return excerpt


def _canonical_asset(item: CryptoOccurrence, source_names: set[str]) -> str:
    if item.primitive in {"PROTOCOL_VERSION", "CRYPTO_PROVIDER", "CRYPTO_LIBRARY"}:
        if item.primitive == "CRYPTO_PROVIDER":
            return f"{item.primitive}:{item.provider or item.algorithm_variant}"
        ecosystem = str(item.metadata.get("ecosystem", ""))
        return f"{item.primitive}:{item.library or ecosystem}"
    path = PurePosixPath(item.evidence.source_file)
    if path.suffix.lower() in {".c", ".cc", ".cpp"} and str(path.with_suffix("")) in source_names:
        return str(path.with_suffix(""))
    return item.evidence.source_file
