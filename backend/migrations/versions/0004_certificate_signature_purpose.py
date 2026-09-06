"""Add certificate-signature purpose without rewriting existing occurrences.

Revision ID: 0004_cert_sig
Revises: 0003_artifact_uploads
"""

from alembic import op

revision = "0004_cert_sig"
down_revision = "0003_artifact_uploads"
branch_labels = None
depends_on = None

PURPOSES = (
    "DIGITAL_SIGNATURE", "KEY_ESTABLISHMENT", "PUBLIC_KEY_ENCRYPTION",
    "SYMMETRIC_ENCRYPTION", "MESSAGE_AUTHENTICATION", "HASHING",
    "PASSWORD_HASHING", "KEY_DERIVATION", "RANDOM_GENERATION",
    "CERTIFICATE_AUTHENTICATION", "CERTIFICATE_SIGNATURE",
    "TLS_KEY_ESTABLISHMENT", "DATA_INTEGRITY", "UNKNOWN",
)


def _enum_sql(values: tuple[str, ...]) -> str:
    return ",".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.execute(f"ALTER TABLE crypto_occurrences MODIFY purpose ENUM({_enum_sql(PURPOSES)}) NOT NULL")


def downgrade() -> None:
    op.execute("UPDATE crypto_occurrences SET purpose='DIGITAL_SIGNATURE' WHERE purpose='CERTIFICATE_SIGNATURE'")
    old = tuple(value for value in PURPOSES if value != "CERTIFICATE_SIGNATURE")
    op.execute(f"ALTER TABLE crypto_occurrences MODIFY purpose ENUM({_enum_sql(old)}) NOT NULL")
