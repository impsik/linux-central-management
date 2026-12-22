"""Per-host update management preference and authenticated native updater evidence."""
from alembic import op
import sqlalchemy as sa

revision = "20261221_00"
down_revision = "20261216_00"
branch_labels = depends_on = None


def upgrade():
    op.add_column("hosts", sa.Column("update_mode", sa.String(16), nullable=True))
    op.add_column("hosts", sa.Column("update_evidence", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("hosts", "update_evidence")
    op.drop_column("hosts", "update_mode")
