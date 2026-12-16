"""Independent reboot settings. NULL preserves the previous schedule."""
from alembic import op
import sqlalchemy as sa

revision = "20261216_00"
down_revision = "20261215_01"
branch_labels = depends_on = None


def upgrade():
    op.add_column("cve_patch_policy", sa.Column("reboot_plan", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("cve_patch_policy", "reboot_plan")
