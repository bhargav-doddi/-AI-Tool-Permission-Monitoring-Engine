"""Phase 3 Task 5 durable evaluation jobs and audit chain state.

Revision ID: 9a6f2c81d4b7
Revises: 7c4a91d2e6b5
Create Date: 2026-12-16

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9a6f2c81d4b7"
down_revision: Union[str, Sequence[str], None] = "7c4a91d2e6b5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

GENESIS = "0" * 64


def upgrade() -> None:
    op.create_table(
        "audit_chain_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("next_sequence", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_state_singleton"),
        sa.CheckConstraint("next_sequence >= 1", name="ck_audit_chain_next_sequence"),
        sa.PrimaryKeyConstraint("id"),
    )
    connection = op.get_bind()
    latest = connection.execute(sa.text(
        "SELECT sequence, event_hash FROM ("
        "SELECT sequence, event_hash FROM audit_events UNION ALL "
        "SELECT sequence, event_hash FROM audit_event_archive"
        ") AS audit_chain ORDER BY sequence DESC LIMIT 1"
    )).first()
    connection.execute(
        sa.text(
            "INSERT INTO audit_chain_state (id, next_sequence, head_hash) "
            "VALUES (1, :next_sequence, :head_hash)"
        ),
        {
            "next_sequence": latest.sequence + 1 if latest is not None else 1,
            "head_hash": latest.event_hash if latest is not None else GENESIS,
        },
    )
    op.create_table(
        "evaluation_queue_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_evaluation_queue_state_singleton"),
        sa.PrimaryKeyConstraint("id"),
    )
    connection.execute(sa.text(
        "INSERT INTO evaluation_queue_state (id, revision) VALUES (1, 0)"
    ))
    op.create_table(
        "evaluation_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_token", sa.String(length=36), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("idempotency_key_hash", sa.String(length=64), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_evaluation_job_status",
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND max_attempts >= 1",
            name="ck_evaluation_job_attempts",
        ),
        sa.ForeignKeyConstraint(["id"], ["test_runs.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "idempotency_key_hash",
                            name="uq_evaluation_job_user_idempotency"),
    )
    op.create_index(
        "ix_evaluation_jobs_queue",
        "evaluation_jobs",
        ["status", "available_at", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    connection = op.get_bind()
    active_jobs = connection.execute(sa.text(
        "SELECT COUNT(*) FROM evaluation_jobs"
    )).scalar_one()
    active_audit_events = connection.execute(sa.text(
        "SELECT (SELECT COUNT(*) FROM audit_events) + "
        "(SELECT COUNT(*) FROM audit_event_archive)"
    )).scalar_one()
    if active_jobs or active_audit_events:
        raise RuntimeError(
            "Refusing to downgrade Task 5 schema while evaluation jobs or audit history exist"
        )
    op.drop_index("ix_evaluation_jobs_queue", table_name="evaluation_jobs")
    op.drop_table("evaluation_jobs")
    op.drop_table("evaluation_queue_state")
    op.drop_table("audit_chain_state")
