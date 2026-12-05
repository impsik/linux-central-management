"""Persist the next daily usage-report slot across restarts."""

import sqlalchemy as sa
from alembic import op

revision = "20261205_00"
down_revision = "20261204_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "portal_telemetry",
        sa.Column("next_report_at", sa.BigInteger(), nullable=False, server_default="0"),
    )


def downgrade():
    op.drop_column("portal_telemetry", "next_report_at")
