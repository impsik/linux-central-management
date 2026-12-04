"""Track successful update checks and when a reboot was first observed."""
from alembic import op
import sqlalchemy as sa

revision = "20261122_00"
down_revision = "20261121_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("hosts", sa.Column("package_updates_checked_at", sa.DateTime(timezone=True)))
    op.add_column("hosts", sa.Column("reboot_required_since", sa.DateTime(timezone=True)))
    op.execute("""
        UPDATE hosts SET package_updates_checked_at = (
            SELECT max(host_package_updates.checked_at)
            FROM host_package_updates WHERE host_package_updates.host_id = hosts.id
        )
    """)


def downgrade():
    op.drop_column("hosts", "reboot_required_since")
    op.drop_column("hosts", "package_updates_checked_at")
