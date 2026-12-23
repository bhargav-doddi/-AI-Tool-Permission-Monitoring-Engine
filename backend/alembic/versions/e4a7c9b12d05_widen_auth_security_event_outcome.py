"""Widen auth_security_events.outcome to String(64) for PostgreSQL compatibility.

Revision ID: e4a7c9b12d05
Revises: c8e2a1f4b903
Create Date: 2026-12-17

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e4a7c9b12d05"
down_revision: Union[str, Sequence[str], None] = "c8e2a1f4b903"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("auth_security_events", schema=None) as batch_op:
        batch_op.alter_column(
            "outcome",
            existing_type=sa.String(length=24),
            type_=sa.String(length=64),
            existing_nullable=False,
        )


def downgrade() -> None:
    connection = op.get_bind()
    too_long = connection.execute(
        sa.text("SELECT COUNT(*) FROM auth_security_events WHERE LENGTH(outcome) > 24")
    ).scalar_one()
    if too_long:
        raise RuntimeError(
            "Refusing to downgrade auth_security_events.outcome while values exceed 24 characters"
        )
    with op.batch_alter_table("auth_security_events", schema=None) as batch_op:
        batch_op.alter_column(
            "outcome",
            existing_type=sa.String(length=64),
            type_=sa.String(length=24),
            existing_nullable=False,
        )
