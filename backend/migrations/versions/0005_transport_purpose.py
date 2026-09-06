"""Add transport-security purpose for protocol-version inventory.

Revision ID: 0005_transport
Revises: 0004_cert_sig
"""

from alembic import op

revision = "0005_transport"
down_revision = "0004_cert_sig"
branch_labels = None
depends_on = None

PURPOSES = (
    "DIGITAL_SIGNATURE", "KEY_ESTABLISHMENT", "PUBLIC_KEY_ENCRYPTION",
    "SYMMETRIC_ENCRYPTION", "MESSAGE_AUTHENTICATION", "HASHING",
    "PASSWORD_HASHING", "KEY_DERIVATION", "RANDOM_GENERATION",
    "CERTIFICATE_AUTHENTICATION", "CERTIFICATE_SIGNATURE",
    "TLS_KEY_ESTABLISHMENT", "TRANSPORT_SECURITY", "DATA_INTEGRITY", "UNKNOWN",
)


def _enum_sql(values: tuple[str, ...]) -> str:
    return ",".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.execute(f"ALTER TABLE crypto_occurrences MODIFY purpose ENUM({_enum_sql(PURPOSES)}) NOT NULL")


def downgrade() -> None:
    op.execute("UPDATE crypto_occurrences SET purpose='TLS_KEY_ESTABLISHMENT' WHERE purpose='TRANSPORT_SECURITY'")
    old = tuple(value for value in PURPOSES if value != "TRANSPORT_SECURITY")
    op.execute(f"ALTER TABLE crypto_occurrences MODIFY purpose ENUM({_enum_sql(old)}) NOT NULL")
