"""Signed audit checkpoints and controlled archive pruning.

Revision ID: b314f50c9e72
Revises: 9a6f2c81d4b7
Create Date: 2026-12-16

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b314f50c9e72"
down_revision: Union[str, Sequence[str], None] = "9a6f2c81d4b7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "audit_checkpoints",
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_checkpoint_digest", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=False),
        sa.Column("checkpoint_digest", sa.String(length=64), nullable=False),
        sa.CheckConstraint("sequence >= 1", name="ck_audit_checkpoint_sequence"),
        sa.PrimaryKeyConstraint("sequence"),
        sa.UniqueConstraint("checkpoint_digest", name="uq_audit_checkpoint_digest"),
    )
    with op.batch_alter_table("audit_retention_runs") as batch:
        batch.add_column(
            sa.Column("deleted_archive_event_count", sa.Integer(), server_default="0", nullable=False)
        )
        batch.add_column(sa.Column("checkpoint_sequence", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("archive_pruning_skipped", sa.Boolean(), server_default=sa.false(), nullable=False)
        )


def downgrade() -> None:
    connection = op.get_bind()
    checkpoint_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM audit_checkpoints")
    ).scalar_one()
    deleted_archive_count = connection.execute(
        sa.text("SELECT COALESCE(SUM(deleted_archive_event_count), 0) FROM audit_retention_runs")
    ).scalar_one()
    if checkpoint_count or deleted_archive_count:
        raise RuntimeError(
            "Refusing to downgrade while signed audit checkpoints or pruned history exist"
        )
    with op.batch_alter_table("audit_retention_runs") as batch:
        batch.drop_column("archive_pruning_skipped")
        batch.drop_column("checkpoint_sequence")
        batch.drop_column("deleted_archive_event_count")
    op.drop_table("audit_checkpoints")
