"""device and changes reports

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-19 04:07:18.694712
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0009'
down_revision: Union[str, None] = '0008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_constraint("ck_reports_type", "reports", type_="check")
    op.create_check_constraint("ck_reports_type", "reports",
                               "type IN ('executive', 'technical', 'compliance', 'remediation', 'device', 'changes')")


def downgrade() -> None:
    op.execute("DELETE FROM reports WHERE type IN ('device', 'changes')")
    op.drop_constraint("ck_reports_type", "reports", type_="check")
    op.create_check_constraint("ck_reports_type", "reports", "type IN ('executive', 'technical', 'compliance', 'remediation')")
