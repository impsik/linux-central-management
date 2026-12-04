"""Store the time and availability of the agent reboot check."""
from alembic import op
import sqlalchemy as sa

revision = "20261122_01"
down_revision = "20261122_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("hosts", sa.Column("reboot_checked_at", sa.DateTime(timezone=True)))
    op.add_column("hosts", sa.Column("reboot_status_known", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade():
    op.drop_column("hosts", "reboot_status_known")
    op.drop_column("hosts", "reboot_checked_at")
