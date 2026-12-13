"""Disable monitoring before downgrade. The interval is discarded on rollback."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_04"
down_revision = "20261213_03"
branch_labels = depends_on = None


def upgrade():
    table = op.create_table("baseline_schedule",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("hours", sa.Integer, nullable=False),
        sa.Column("next_at", sa.DateTime(timezone=True)),
        sa.Column("last_at", sa.DateTime(timezone=True)),
        sa.Column("targets", sa.Integer))
    op.bulk_insert(table, [{"id": 1, "hours": 0}])


def downgrade():
    op.drop_table("baseline_schedule")
