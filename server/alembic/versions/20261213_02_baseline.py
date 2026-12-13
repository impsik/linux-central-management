"""Read-only baseline history. Downgrade discards samples, not job records."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_02"
down_revision = "20261213_01"
branch_labels = depends_on = None


def upgrade():
    op.create_table("baseline_samples",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("host_id", sa.Uuid(), sa.ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checks", sa.JSON(), nullable=False))
    op.create_index("ix_baseline_host_time", "baseline_samples", ["host_id", "observed_at"])


def downgrade():
    op.drop_table("baseline_samples")
