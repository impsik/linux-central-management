"""Record package transaction grouping and initiators."""
from alembic import op
import sqlalchemy as sa

revision = "20261124_01"
down_revision = "20261124_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("host_package_events", sa.Column("transaction_key", sa.String()))
    op.add_column("host_package_events", sa.Column("initiator", sa.String()))
    op.add_column("host_package_events", sa.Column("is_dependency", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_host_package_events_transaction", "host_package_events", ["agent_id", "transaction_key", "is_dependency"])


def downgrade():
    op.drop_index("ix_host_package_events_transaction", table_name="host_package_events")
    op.drop_column("host_package_events", "is_dependency")
    op.drop_column("host_package_events", "initiator")
    op.drop_column("host_package_events", "transaction_key")
