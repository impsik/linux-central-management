"""Store the portal's independently generated ID and reported VM status."""

import sqlalchemy as sa
from alembic import op

revision = "20261204_00"
down_revision = "20261124_02"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("hosts", sa.Column("virtual_machine", sa.Boolean(), nullable=True))
    op.create_table(
        "portal_telemetry",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("portal_id", sa.Uuid(), nullable=False),
    )


def downgrade():
    op.drop_table("portal_telemetry")
    op.drop_column("hosts", "virtual_machine")
