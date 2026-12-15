"""Singleton CVE schedule and bounded worker status."""
from alembic import op
import sqlalchemy as sa

revision = "20261215_01"
down_revision = "20261215_00"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "portal_worker",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("schedule", sa.JSON(), nullable=False),
        sa.Column("next_at", sa.DateTime(timezone=True)),
        sa.Column("requested", sa.Boolean(), nullable=False),
        sa.Column("heartbeat", sa.DateTime(timezone=True)),
        sa.Column("activity", sa.JSON(), nullable=False),
        sa.Column("last_result", sa.JSON(), nullable=False),
    )


def downgrade():
    op.drop_table("portal_worker")
