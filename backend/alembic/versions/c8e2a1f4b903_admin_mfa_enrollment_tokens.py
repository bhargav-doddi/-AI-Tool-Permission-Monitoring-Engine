"""Track single-use Admin MFA enrollment tokens.

Revision ID: c8e2a1f4b903
Revises: b314f50c9e72
Create Date: 2026-12-17

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c8e2a1f4b903"
down_revision: Union[str, Sequence[str], None] = "b314f50c9e72"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "admin_mfa_enrollment_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_jti_digest", sa.String(length=64), nullable=False),
        sa.Column("issued_by_operator", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_jti_digest"),
    )
    op.create_index(
        "ix_admin_mfa_enrollment_tokens_user_expires",
        "admin_mfa_enrollment_tokens",
        ["user_id", "expires_at"],
        unique=False,
    )


def downgrade() -> None:
    connection = op.get_bind()
    token_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM admin_mfa_enrollment_tokens")
    ).scalar_one()
    if token_count:
        raise RuntimeError(
            "Refusing to downgrade while Admin MFA enrollment token records exist"
        )
    op.drop_index(
        "ix_admin_mfa_enrollment_tokens_user_expires",
        table_name="admin_mfa_enrollment_tokens",
    )
    op.drop_table("admin_mfa_enrollment_tokens")
