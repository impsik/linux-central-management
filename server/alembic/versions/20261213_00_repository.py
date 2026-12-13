"""Last explicit repository check, independently of cached inventories."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_00"
down_revision = "20261212_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("hosts", sa.Column("repository_check", sa.JSON))


def downgrade():
    op.drop_column("hosts", "repository_check")
