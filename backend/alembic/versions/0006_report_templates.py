"""report templates

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-19 02:21:29.434055
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0006'
down_revision: Union[str, None] = '0005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Two new report templates: compliance assessment and remediation plan.
    op.drop_constraint("ck_reports_type", "reports", type_="check")
    op.create_check_constraint("ck_reports_type", "reports", "type IN ('executive', 'technical', 'compliance', 'remediation')")


def downgrade() -> None:
    op.execute("DELETE FROM reports WHERE type IN ('compliance', 'remediation')")
    op.drop_constraint("ck_reports_type", "reports", type_="check")
    op.create_check_constraint("ck_reports_type", "reports", "type IN ('executive', 'technical')")
