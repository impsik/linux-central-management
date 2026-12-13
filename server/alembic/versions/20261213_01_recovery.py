"""Track per-host job recovery separately from package outcomes."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_01"
down_revision = "20261213_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("job_runs", sa.Column("recovery_state", sa.String(32)))
    op.add_column("job_runs", sa.Column("recovery_at", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("job_runs", "recovery_at")
    op.drop_column("job_runs", "recovery_state")
