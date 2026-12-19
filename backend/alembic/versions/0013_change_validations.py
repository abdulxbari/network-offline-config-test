"""change validations

Revision ID: 0013
Revises: 0012
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: Union[str, None] = "0012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "change_validations",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("assessment_id", sa.String(length=40), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=True),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("via", sa.String(length=8), nullable=False),
        sa.Column("policy", sa.String(length=8), nullable=False),
        sa.Column("verdict", sa.String(length=8), nullable=False),
        sa.Column("counts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("reasons", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("verdict IN ('pass', 'fail', 'report')", name="ck_change_validations_verdict"),
        sa.ForeignKeyConstraint(["assessment_id"], ["assessments.id"], name="fk_change_validations_assessment_id_assessments", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], name="fk_change_validations_device_id_devices", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_change_validations_user_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_change_validations"),
    )
    op.create_index("ix_change_validations_assessment_id", "change_validations", ["assessment_id"])


def downgrade() -> None:
    op.drop_index("ix_change_validations_assessment_id", table_name="change_validations")
    op.drop_table("change_validations")
