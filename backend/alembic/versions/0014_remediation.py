"""remediation tracking

Revision ID: 0014
Revises: 0013
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: Union[str, None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("owner_id", sa.UUID(), nullable=True))
    op.add_column("findings", sa.Column("due_date", sa.Date(), nullable=True))
    op.add_column("findings", sa.Column("work_state", sa.String(length=16), server_default="todo", nullable=False))
    op.add_column("findings", sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key("fk_findings_owner_id_users", "findings", "users", ["owner_id"], ["id"], ondelete="SET NULL")
    op.create_check_constraint("ck_findings_work_state", "findings", "work_state IN ('todo', 'in_progress', 'ready')")
    op.create_table(
        "finding_events",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.String(length=24), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=True),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], name="fk_finding_events_finding_id_findings", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_finding_events_user_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_finding_events"),
    )
    op.create_index("ix_finding_events_finding_id", "finding_events", ["finding_id"])


def downgrade() -> None:
    op.drop_index("ix_finding_events_finding_id", table_name="finding_events")
    op.drop_table("finding_events")
    op.drop_constraint("ck_findings_work_state", "findings", type_="check")
    op.drop_constraint("fk_findings_owner_id_users", "findings", type_="foreignkey")
    for c in ("verified_at", "work_state", "due_date", "owner_id"):
        op.drop_column("findings", c)
