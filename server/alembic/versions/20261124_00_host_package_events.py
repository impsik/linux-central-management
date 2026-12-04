"""Store confirmed package changes independently of CVE evidence."""
from alembic import op
import sqlalchemy as sa

revision = "20261124_00"
down_revision = "20261122_01"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "host_package_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("manager", sa.String(), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("transaction_id", sa.String()),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("package", sa.String(), nullable=False),
        sa.Column("arch", sa.String(), nullable=False),
        sa.Column("before_version", sa.String()),
        sa.Column("after_version", sa.String()),
        sa.Column("host_snapshot", sa.JSON(), nullable=False),
    )
    op.create_index("ix_host_package_events_time", "host_package_events", ["occurred_at", "id"])
    op.create_index("ix_host_package_events_package_time", "host_package_events", ["package", "occurred_at"])
    op.create_index("ix_host_package_events_agent_time", "host_package_events", ["agent_id", "occurred_at"])


def downgrade():
    op.drop_table("host_package_events")
