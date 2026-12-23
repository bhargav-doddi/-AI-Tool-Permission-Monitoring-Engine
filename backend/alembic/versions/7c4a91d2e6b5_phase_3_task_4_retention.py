"""Phase 3 Task 4 audit retention schema

Revision ID: 7c4a91d2e6b5
Revises: 0f0c26923a4e
Create Date: 2026-12-20

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "7c4a91d2e6b5"
down_revision: Union[str, Sequence[str], None] = "0f0c26923a4e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "audit_event_archive",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("tool_name", sa.String(length=80), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=False),
        sa.Column("redacted_arguments", sa.Text(), nullable=False),
        sa.Column("redacted_outcome", sa.Text(), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_hash"),
        sa.UniqueConstraint("sequence", name="uq_audit_archive_sequence"),
    )
    op.create_index(
        "ix_audit_event_archive_occurred_at",
        "audit_event_archive",
        ["occurred_at"],
        unique=False,
    )
    op.create_table(
        "audit_retention_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cutoff_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("archived_event_count", sa.Integer(), nullable=False),
        sa.Column("deleted_auth_event_count", sa.Integer(), nullable=False),
        sa.Column("chain_valid", sa.Boolean(), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "status IN ('running', 'succeeded', 'failed')",
            name="ck_audit_retention_run_status",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_audit_retention_runs_started_at",
        "audit_retention_runs",
        ["started_at"],
        unique=False,
    )


def downgrade() -> None:
    connection = op.get_bind()
    archive_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM audit_event_archive")
    ).scalar_one()
    run_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM audit_retention_runs")
    ).scalar_one()
    if archive_count or run_count:
        raise RuntimeError("Refusing to downgrade while audit archive or retention records exist")
    op.drop_index("ix_audit_retention_runs_started_at", table_name="audit_retention_runs")
    op.drop_table("audit_retention_runs")
    op.drop_index("ix_audit_event_archive_occurred_at", table_name="audit_event_archive")
    op.drop_table("audit_event_archive")
