"""Downgrade removes baseline exceptions. Audit events remain available."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_03"
down_revision = "20261213_02"
branch_labels = depends_on = None


def upgrade():
    op.create_table("baseline_exceptions",
        sa.Column("host_id", sa.Uuid(), sa.ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("control", sa.String(40), primary_key=True),
        sa.Column("reason", sa.String(240), nullable=False),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False))


def downgrade():
    op.drop_table("baseline_exceptions")
