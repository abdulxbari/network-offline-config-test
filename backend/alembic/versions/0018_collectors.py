"""config collectors

Revision ID: 0018
Revises: 0017
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0018"
down_revision: Union[str, None] = "0017"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    j = postgresql.JSONB(astext_type=sa.Text())
    op.create_table(
        "collectors",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("path", sa.String(length=500), nullable=False),
        sa.Column("pattern", sa.String(length=120), nullable=False),
        sa.Column("assessment_id", sa.String(length=40), nullable=False),
        sa.Column("interval_minutes", sa.Integer(), nullable=False),
        sa.Column("run_after", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("state", j, nullable=False),
        sa.Column("last_pull_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=8), nullable=False),
        sa.Column("last_message", sa.Text(), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["assessment_id"], ["assessments.id"], name="fk_collectors_assessment_id_assessments", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], name="fk_collectors_created_by_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_collectors"),
    )
    op.create_index("ix_collectors_assessment_id", "collectors", ["assessment_id"])
    op.create_table(
        "collector_pulls",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("collector_id", sa.UUID(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("trigger", sa.String(length=12), nullable=False),
        sa.Column("found", sa.Integer(), nullable=False),
        sa.Column("changed", sa.Integer(), nullable=False),
        sa.Column("imported", sa.Integer(), nullable=False),
        sa.Column("errors", j, nullable=False),
        sa.Column("commit", sa.String(length=40), nullable=False),
        sa.Column("run_job_id", sa.UUID(), nullable=True),
        sa.ForeignKeyConstraint(["collector_id"], ["collectors.id"], name="fk_collector_pulls_collector_id_collectors", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_collector_pulls"),
    )
    op.create_index("ix_collector_pulls_collector_id", "collector_pulls", ["collector_id"])


def downgrade() -> None:
    op.drop_table("collector_pulls")
    op.drop_table("collectors")
