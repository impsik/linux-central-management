"""Store the verified result of a scheduled CVE patch."""
from alembic import op
import sqlalchemy as sa

revision = "20261124_02"
down_revision = "20261124_01"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("job_runs", sa.Column("result", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("job_runs", "result")
