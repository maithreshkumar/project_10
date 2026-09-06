from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa, x25519, x448

from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose


def _public_key_details(key) -> tuple[str, str | None, int | None, str | None]:
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", f"RSA-{key.key_size}", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.name, key.key_size, key.curve.name
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", f"DSA-{key.key_size}", key.key_size, None
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "EdDSA", "Ed25519", 256, "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "EdDSA", "Ed448", 448, "Ed448"
    if isinstance(key, x25519.X25519PublicKey):
        return "X25519", "X25519", 256, "X25519"
    if isinstance(key, x448.X448PublicKey):
        return "X448", "X448", 448, "X448"
    return "UNKNOWN", type(key).__name__, None, None


def _load_certificates(raw: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return x509.load_pem_x509_certificates(raw)
    return [x509.load_der_x509_certificate(raw)]


def scan_certificate(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    if b"PRIVATE KEY-----" in raw:
        header = next((line.decode("ascii", "ignore") for line in raw.splitlines() if b"PRIVATE KEY-----" in line), "PRIVATE KEY")
        encrypted = b"ENCRYPTED PRIVATE KEY" in raw
        family, variant, key_size, curve = "UNKNOWN", None, None, None
        if not encrypted:
            try:
                private_key = serialization.load_pem_private_key(raw, password=None)
                family, variant, key_size, curve = _public_key_details(private_key.public_key())
            except (TypeError, ValueError):
                # Presence is still useful evidence. Never retain or expose private material.
                pass
        return [CryptoOccurrence(
            algorithm_family=family, algorithm_variant=variant, primitive="PRIVATE_KEY_MATERIAL",
            operation=None, purpose=SecurityPurpose.UNKNOWN, evidence_class=EvidenceClass.CAPABILITY,
            confidence=98, evidence=Evidence(relative_name, 1, 1, header, "CERT-PRIVATE-KEY-PRESENCE"),
            key_size=key_size, curve=curve,
            metadata={"private_key_present": True, "encrypted": encrypted, "raw_material_stored": False},
        )], []
    if b"PUBLIC KEY-----" in raw:
        try:
            public_key = serialization.load_pem_public_key(raw)
        except ValueError as exc:
            return [], [f"{relative_name}: invalid public key ({type(exc).__name__})"]
        family, variant, key_size, curve = _public_key_details(public_key)
        return [CryptoOccurrence(
            algorithm_family=family, algorithm_variant=variant, primitive="PUBLIC_KEY_MATERIAL",
            operation=None, purpose=SecurityPurpose.UNKNOWN, evidence_class=EvidenceClass.CAPABILITY,
            confidence=100, evidence=Evidence(relative_name, 1, 1, "PEM public key", "CERT-PUBLIC-KEY-MATERIAL"),
            key_size=key_size, curve=curve, metadata={"raw_material_stored": False},
        )], []
    try:
        certificates = _load_certificates(raw)
    except ValueError as exc:
        return [], [f"{relative_name}: invalid certificate ({type(exc).__name__})"]
    occurrences: list[CryptoOccurrence] = []
    for certificate in certificates:
        family, variant, key_size, curve = _public_key_details(certificate.public_key())
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        metadata = {
            "subject": certificate.subject.rfc4514_string(), "issuer": certificate.issuer.rfc4514_string(),
            "serial_number": str(certificate.serial_number), "not_before": certificate.not_valid_before_utc.isoformat(),
            "not_after": certificate.not_valid_after_utc.isoformat(), "fingerprint_sha256": fingerprint,
        }
        occurrences.append(CryptoOccurrence(
            algorithm_family=family, algorithm_variant=variant, primitive="CERTIFICATE_PUBLIC_KEY",
            operation="AUTHENTICATE", purpose=SecurityPurpose.CERTIFICATE_AUTHENTICATION,
            evidence_class=EvidenceClass.CONFIRMED_USAGE, confidence=100,
            evidence=Evidence(relative_name, 1, 1, f"X.509 subject={metadata['subject']} fingerprint={fingerprint}", "CERT-PUBLIC-KEY"),
            key_size=key_size, curve=curve, metadata=metadata,
        ))
        signature_name = certificate.signature_algorithm_oid._name or certificate.signature_algorithm_oid.dotted_string
        signature_upper = signature_name.upper()
        signature_family = "RSA" if "RSA" in signature_upper else "ECDSA" if "ECDSA" in signature_upper else "DSA" if "DSA" in signature_upper else "UNKNOWN"
        signature_hash = certificate.signature_hash_algorithm.name if certificate.signature_hash_algorithm else None
        digest = signature_hash.upper().replace("SHA", "SHA-") if signature_hash else None
        if signature_family == "RSA" and digest:
            signature_variant = f"RSA-{digest.replace('-', '')}"
        elif signature_family == "ECDSA" and digest:
            signature_variant = f"ECDSA-{digest}"
        else:
            signature_variant = signature_name
        occurrences.append(CryptoOccurrence(
            algorithm_family=signature_family, algorithm_variant=signature_variant, primitive="CERTIFICATE_SIGNATURE",
            operation="VERIFY", purpose=SecurityPurpose.CERTIFICATE_SIGNATURE,
            evidence_class=EvidenceClass.CONFIRMED_USAGE, confidence=100,
            evidence=Evidence(relative_name, 1, 1, f"X.509 signature OID={certificate.signature_algorithm_oid.dotted_string}", "CERT-SIGNATURE"),
            padding="PKCS1-v1_5" if signature_family == "RSA" else None,
            digest=digest,
            metadata={
                "fingerprint_sha256": fingerprint,
                "signature_oid": certificate.signature_algorithm_oid.dotted_string,
                "observed_signature_name": signature_name,
                "context": "X509_CERTIFICATE_SIGNATURE",
            },
        ))
    return occurrences, []
