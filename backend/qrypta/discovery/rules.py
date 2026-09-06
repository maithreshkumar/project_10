from dataclasses import dataclass

from qrypta.domain import SecurityPurpose


@dataclass(frozen=True, slots=True)
class ApiRule:
    rule_id: str
    symbols: tuple[str, ...]
    algorithm_family: str
    variant: str | None
    primitive: str
    purpose: SecurityPurpose
    operation: str | None = None
    confidence: int = 95


PYTHON_API_RULES = (
    ApiRule("PY-HASHLIB-MD5", ("hashlib.md5",), "MD5", "MD5", "HASH", SecurityPurpose.DATA_INTEGRITY, "DIGEST"),
    ApiRule("PY-HASHLIB-SHA1", ("hashlib.sha1",), "SHA", "SHA-1", "HASH", SecurityPurpose.HASHING, "DIGEST"),
    ApiRule("PY-CRYPTOGRAPHY-SHA1", ("hashes.SHA1",), "SHA", "SHA-1", "HASH", SecurityPurpose.HASHING, "DIGEST"),
    ApiRule("PY-HASHLIB-SHA2", ("hashlib.sha256", "hashlib.sha384", "hashlib.sha512"), "SHA", None, "HASH", SecurityPurpose.HASHING, "DIGEST", 92),
    ApiRule("PY-HMAC", ("hmac.new", "hmac.digest"), "HMAC", None, "MAC", SecurityPurpose.MESSAGE_AUTHENTICATION, "MAC"),
    ApiRule("PY-PBKDF2", ("hashlib.pbkdf2_hmac",), "PBKDF2", None, "KDF", SecurityPurpose.KEY_DERIVATION, "DERIVE"),
    ApiRule("PY-SCRYPT", ("hashlib.scrypt",), "SCRYPT", None, "PASSWORD_HASH", SecurityPurpose.PASSWORD_HASHING, "DERIVE"),
    ApiRule("PY-FERNET", ("cryptography.fernet.Fernet", "Fernet"), "AES", "Fernet", "AEAD", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT", 88),
    ApiRule("PY-AES", ("AESGCM", "AESGCM.generate_key", "AESSIV", "algorithms.AES"), "AES", None, "BLOCK_CIPHER", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    ApiRule("PY-AES-ECB", ("modes.ECB",), "AES", "AES-ECB", "BLOCK_CIPHER", SecurityPurpose.SYMMETRIC_ENCRYPTION, "ENCRYPT_DECRYPT"),
    ApiRule("PY-RSA-GENERATE", ("rsa.generate_private_key",), "RSA", None, "PUBLIC_KEY", SecurityPurpose.UNKNOWN, "KEY_GENERATION"),
    ApiRule("PY-RSA-SIGN", ("private_key.sign", "rsa_private_key.sign"), "RSA", None, "SIGNATURE", SecurityPurpose.DIGITAL_SIGNATURE, "SIGN", 86),
    ApiRule("PY-ECDSA", ("ec.ECDSA",), "ECDSA", None, "SIGNATURE", SecurityPurpose.DIGITAL_SIGNATURE, "SIGN_VERIFY"),
    ApiRule("PY-X25519", ("X25519PrivateKey.exchange", "X25519PrivateKey.generate"), "X25519", "X25519", "KEY_AGREEMENT", SecurityPurpose.KEY_ESTABLISHMENT, "EXCHANGE"),
    ApiRule("PY-SECRETS", ("secrets.token_bytes", "os.urandom"), "CSPRNG", None, "RANDOM", SecurityPurpose.RANDOM_GENERATION, "GENERATE", 98),
)

CONFIG_ALGORITHMS = {
    "RS256": ("RSA", "RSA-SHA256", SecurityPurpose.DIGITAL_SIGNATURE),
    "ES256": ("ECDSA", "ECDSA-P256-SHA256", SecurityPurpose.DIGITAL_SIGNATURE),
    "TLSV1.0": ("PROTOCOL", "TLSv1.0", SecurityPurpose.TRANSPORT_SECURITY),
    "TLSV1.1": ("PROTOCOL", "TLSv1.1", SecurityPurpose.TRANSPORT_SECURITY),
    "TLSV1.2": ("PROTOCOL", "TLSv1.2", SecurityPurpose.TRANSPORT_SECURITY),
    "TLSV1.3": ("PROTOCOL", "TLSv1.3", SecurityPurpose.TRANSPORT_SECURITY),
    "TLS1.0": ("PROTOCOL", "TLSv1.0", SecurityPurpose.TRANSPORT_SECURITY),
    "TLS1.1": ("PROTOCOL", "TLSv1.1", SecurityPurpose.TRANSPORT_SECURITY),
    "TLS1.2": ("PROTOCOL", "TLSv1.2", SecurityPurpose.TRANSPORT_SECURITY),
    "TLS1.3": ("PROTOCOL", "TLSv1.3", SecurityPurpose.TRANSPORT_SECURITY),
    "AES-256-GCM": ("AES", "AES-256-GCM", SecurityPurpose.SYMMETRIC_ENCRYPTION),
    "AES_256_GCM": ("AES", "AES-256-GCM", SecurityPurpose.SYMMETRIC_ENCRYPTION),
    "SHA1": ("SHA", "SHA-1", SecurityPurpose.DATA_INTEGRITY),
}

CRYPTO_DEPENDENCIES = {
    "cryptography": ("OpenSSL", "Python cryptography"),
    "pycryptodome": ("PyCryptodome", "Python"),
    "pyjwt": ("PyJWT", "Python"),
    "openssl": ("OpenSSL", "Native"),
    "libsodium": ("libsodium", "Native"),
    "bouncycastle": ("Bouncy Castle", "Java"),
    "jsonwebtoken": ("jsonwebtoken", "JavaScript"),
    "node-forge": ("Forge", "JavaScript"),
    "ring": ("ring", "Rust"),
    "rustls": ("rustls", "Rust"),
}
