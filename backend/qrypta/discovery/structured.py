from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # Optional for the dependency-free CLI test surface.
    yaml = None
YamlError = yaml.YAMLError if yaml is not None else ValueError

from qrypta.discovery.rules import CONFIG_ALGORITHMS, CRYPTO_DEPENDENCIES
from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose


def _walk(value: Any, path: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk(item, f"{path}.{key}".strip("."))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]")
    else:
        yield path, value


def _is_policy_document(value: Any) -> bool:
    """Recognize policy/rule declarations so deny-list values are not reported as use."""
    if not isinstance(value, dict) or not isinstance(value.get("rules"), list):
        return False
    rules = [rule for rule in value["rules"] if isinstance(rule, dict)]
    return bool(rules) and all("match" in rule and "action" in rule for rule in rules)


_CRYPTO_KEY_TERMS = (
    "algorithm", "cipher", "signature", "fallback", "migration_target",
    "preferred_algorithm", "pqc_", "post_quantum_", "minimum-version", "minimum_version",
    "kem", "key_exchange", "key-exchange", "group", "aead", "hash", "xof",
)


def _configuration_context(key_path: str) -> str | None:
    key = key_path.rsplit(".", 1)[-1].lower().replace("-", "_")
    if "fallback" in key:
        return "CLASSICAL_FALLBACK"
    if any(term in key for term in ("preferred", "target", "pqc", "post_quantum")):
        return "MIGRATION_TARGET"
    return None


def _migration_state(parsed: Any, key_path: str) -> str | None:
    if not isinstance(parsed, dict) or not key_path.startswith("migration."):
        return None
    migration = parsed.get("migration")
    state = migration.get("state") if isinstance(migration, dict) else None
    return str(state).upper() if state is not None else None


def _algorithm_matches(key_path: str, value: Any) -> list[tuple[str, str, SecurityPurpose, dict[str, str]]]:
    key = key_path.lower()
    if not any(term in key for term in _CRYPTO_KEY_TERMS):
        return []
    text = str(value).strip()
    compact = re.sub(r"[^A-Za-z0-9]", "", text).upper()
    observed = text
    common = {"observed_name": observed}
    ml_kem = re.fullmatch(r"(?:CRYSTALS)?KYBER(512|768|1024)|MLKEM(512|768|1024)", compact)
    if ml_kem:
        size = next(group for group in ml_kem.groups() if group)
        return [("ML-KEM", f"ML-KEM-{size}", SecurityPurpose.KEY_ESTABLISHMENT, common | {
            "standards_status": "STANDARDIZED", "standard": "NIST FIPS 203", "standards_organization": "NIST",
        })]
    ml_dsa = re.fullmatch(r"MLDSA(44|65|87)", compact)
    if ml_dsa:
        variant = f"ML-DSA-{ml_dsa.group(1)}"
        return [("ML-DSA", variant, SecurityPurpose.DIGITAL_SIGNATURE, common | {
            "standards_status": "STANDARDIZED", "standard": "NIST FIPS 204", "standards_organization": "NIST",
        })]
    dilithium = re.fullmatch(r"(?:CRYSTALS)?DILITHIUM(2|3|5)", compact)
    if dilithium:
        variant = {"2": "ML-DSA-44", "3": "ML-DSA-65", "5": "ML-DSA-87"}[dilithium.group(1)]
        return [("ML-DSA", variant, SecurityPurpose.DIGITAL_SIGNATURE, common | {
            "standards_status": "STANDARDIZED", "standard": "NIST FIPS 204", "standards_organization": "NIST",
        })]
    if compact.startswith("SLHDSA") or compact.startswith("SPHINCSPLUS") or compact.startswith("SPHINCS"):
        suffix = re.sub(r"^(?:SLHDSA|SPHINCSPLUS|SPHINCS)", "", compact)
        parameter_sets = {
            f"{hash_family}{strength}{speed}": f"SLH-DSA-{hash_family}-{strength}{speed.lower()}"
            for hash_family in ("SHA2", "SHAKE") for strength in ("128", "192", "256") for speed in ("S", "F")
        }
        variant = parameter_sets.get(suffix)
        if variant is None:
            return [("SLH-DSA", "SLH-DSA", SecurityPurpose.DIGITAL_SIGNATURE, common | {
                "standards_status": "UNDER_EVALUATION", "standards_organization": "NIST", "lineage": "SPHINCS+",
                "notes": "Parameter set was not proven; FIPS 205 standardization is not asserted.",
            })]
        return [("SLH-DSA", variant, SecurityPurpose.DIGITAL_SIGNATURE, common | {
            "standards_status": "STANDARDIZED", "standard": "NIST FIPS 205", "standards_organization": "NIST",
            "lineage": "SPHINCS+",
        })]
    falcon = re.fullmatch(r"(?:FNDSA|FALCON)(512|1024)?", compact)
    if falcon:
        variant = f"FN-DSA-{falcon.group(1)}" if falcon.group(1) else "FN-DSA"
        return [("FN-DSA", variant, SecurityPurpose.DIGITAL_SIGNATURE, common | {
            "standards_status": "IN_DEVELOPMENT", "standard": "NIST FIPS 206 (in development)", "standards_organization": "NIST",
            "lineage": "Falcon",
        })]
    hqc = re.fullmatch(r"HQC(?:128|192|256)?", compact)
    if hqc:
        suffix = compact.removeprefix("HQC")
        return [("HQC", f"HQC-{suffix}" if suffix else "HQC", SecurityPurpose.KEY_ESTABLISHMENT, common | {
            "standards_status": "SELECTED_FOR_STANDARDIZATION", "standard": "NIST PQC additional KEM selection", "standards_organization": "NIST",
        })]
    ascon = re.fullmatch(r"ASCON(AEAD128|HASH256|XOF128|CXOF128)", compact)
    if ascon:
        name = {"AEAD128":"Ascon-AEAD128","HASH256":"Ascon-Hash256","XOF128":"Ascon-XOF128","CXOF128":"Ascon-CXOF128"}[ascon.group(1)]
        purpose = SecurityPurpose.SYMMETRIC_ENCRYPTION if ascon.group(1) == "AEAD128" else SecurityPurpose.HASHING
        return [("ASCON", name, purpose, common | {
            "standards_status": "STANDARDIZED", "standard": "NIST SP 800-232", "standards_organization": "NIST",
            "deployment_context": "CONSTRAINED_DEVICE", "security_function": "XOF" if "XOF" in ascon.group(1) else "AEAD" if ascon.group(1) == "AEAD128" else "HASHING",
        })]
    hybrids = {
        "X25519MLKEM768": ("X25519MLKEM768", "X25519", "ML-KEM-768"),
        "SECP256R1MLKEM768": ("SecP256r1MLKEM768", "secp256r1", "ML-KEM-768"),
        "SECP384R1MLKEM1024": ("SecP384r1MLKEM1024", "secp384r1", "ML-KEM-1024"),
    }
    if compact in hybrids:
        variant, classical, pqc = hybrids[compact]
        return [("HYBRID_TLS", variant, SecurityPurpose.KEY_ESTABLISHMENT, common | {
            "transition_type": "HYBRID", "protocol": "TLS 1.3", "classical_component": classical,
            "pqc_component": pqc, "standards_organization": "IETF", "standards_status": "STANDARDIZED",
            "standard": "IETF TLS hybrid group registry",
        })]
    if compact == "TLSAES256GCMSHA384":
        return [("TLS_CIPHER_SUITE", "TLS_AES_256_GCM_SHA384", SecurityPurpose.TRANSPORT_SECURITY, common | {
            "configuration_context": "TLS_CONFIGURATION", "protocol": "TLS 1.3",
            "components": ["AES-256-GCM", "SHA-384"], "relationship": "CIPHER_SUITE_USES",
        })]
    matches: list[tuple[str, str, SecurityPurpose, dict[str, str]]] = []
    upper = text.upper()
    for token, (family, variant, purpose) in CONFIG_ALGORITHMS.items():
        if token in upper:
            matches.append((family, variant, purpose, {}))
    return matches


def scan_config(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    suffix = path.suffix.lower()
    try:
        raw = path.read_text(encoding="utf-8", errors="strict")
        if suffix == ".json":
            parsed = json.loads(raw)
        elif suffix == ".toml":
            parsed = tomllib.loads(raw)
        elif suffix in {".yaml", ".yml"}:
            if yaml is None:
                return [], [f"{relative_name}: YAML adapter unavailable"]
            parsed = yaml.safe_load(raw)
        else:
            return _scan_line_config(raw, relative_name), []
    except (OSError, UnicodeError, ValueError, YamlError) as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]

    if isinstance(parsed, dict) and {"must_detect", "must_not_confirm"}.intersection(parsed):
        return [], []
    if _is_policy_document(parsed):
        return [], []

    occurrences: list[CryptoOccurrence] = []
    for key_path, value in _walk(parsed):
        for family, variant, purpose, details in _algorithm_matches(key_path, value):
            primitive = "PROTOCOL_VERSION" if family == "PROTOCOL" else "CIPHER_SUITE" if family == "TLS_CIPHER_SUITE" else "HYBRID_KEY_AGREEMENT" if family == "HYBRID_TLS" else "KEY_ENCAPSULATION" if family in {"ML-KEM", "HQC"} else "SIGNATURE" if family in {"ML-DSA", "SLH-DSA", "FN-DSA"} else "XOF" if details.get("security_function") == "XOF" else "CONFIGURATION"
            context = _configuration_context(key_path)
            metadata = dict(details)
            if context and "configuration_context" not in metadata:
                metadata["configuration_context"] = context
            state = _migration_state(parsed, key_path)
            if state:
                metadata["migration_state"] = state
            line = next((number for number, content in enumerate(raw.splitlines(), 1) if key_path.rsplit('.', 1)[-1].replace('_', '-') in content.replace('_', '-')), 1)
            occurrences.append(CryptoOccurrence(
                algorithm_family=family, algorithm_variant=variant, primitive=primitive,
                operation="SELECT", purpose=purpose, evidence_class=EvidenceClass.CONFIGURED,
                confidence=96 if family in {"ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "HQC", "ASCON", "HYBRID_TLS", "TLS_CIPHER_SUITE"} else 90,
                evidence=Evidence(relative_name, line, line, f"{key_path}={str(value)[:240]}", "CONFIG-PQC-ALGORITHM" if family in {"ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "HQC", "ASCON", "HYBRID_TLS"} else "CONFIG-ALGORITHM"),
                protocol=str(metadata.get("protocol")) if metadata.get("protocol") else variant if family == "PROTOCOL" else None, metadata=metadata,
            ))
    return occurrences, []


def _scan_line_config(raw: str, relative_name: str) -> list[CryptoOccurrence]:
    occurrences: list[CryptoOccurrence] = []
    for number, line in enumerate(raw.splitlines(), 1):
        normalized = line.upper()
        for token, (family, variant, purpose) in CONFIG_ALGORITHMS.items():
            if token in normalized:
                primitive = "PROTOCOL_VERSION" if family == "PROTOCOL" else "CONFIGURATION"
                occurrences.append(CryptoOccurrence(
                    algorithm_family=family, algorithm_variant=variant, primitive=primitive,
                    operation="SELECT", purpose=purpose, evidence_class=EvidenceClass.CONFIGURED,
                    confidence=85, evidence=Evidence(relative_name, number, number, line.strip()[:500], "CONFIG-ALGORITHM"),
                    protocol=variant if family == "PROTOCOL" else None,
                ))
    return occurrences


def scan_dependency_manifest(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        raw = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    lowered = raw.lower()
    occurrences: list[CryptoOccurrence] = []
    for package, (provider, ecosystem) in CRYPTO_DEPENDENCIES.items():
        if package in lowered:
            is_library = package in {"pyjwt", "jsonwebtoken"}
            occurrences.append(CryptoOccurrence(
                algorithm_family="LIBRARY" if is_library else "PROVIDER", algorithm_variant=None,
                primitive="CRYPTO_LIBRARY" if is_library else "CRYPTO_PROVIDER",
                operation=None, purpose=SecurityPurpose.UNKNOWN,
                evidence_class=EvidenceClass.CAPABILITY, confidence=62,
                evidence=Evidence(relative_name, 1, 1, f"Dependency manifest declares {package}", "DEPENDENCY-CRYPTO-CAPABILITY"),
                provider=None if is_library else provider, library=package, metadata={"ecosystem": ecosystem},
            ))
    return occurrences, []
