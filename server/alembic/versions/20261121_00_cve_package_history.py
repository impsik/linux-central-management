"""Persist CVE fixes detected in host package-manager history."""
from alembic import op
import sqlalchemy as sa

revision = "20261121_00"
down_revision = "20261120_00"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cve_package_history",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("cve", sa.String(), nullable=False),
        sa.Column("installed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("manager", sa.String(), nullable=False),
        sa.Column("package", sa.String(), nullable=False),
        sa.Column("before_version", sa.String(), nullable=False),
        sa.Column("after_version", sa.String(), nullable=False),
        sa.Column("fixed_version", sa.String(), nullable=False),
        sa.Column("host_snapshot", sa.JSON(), nullable=False),
    )
    op.create_index("ix_cve_package_history_cve_installed", "cve_package_history", ["cve", "installed_at"])
    op.create_index("ix_cve_package_history_agent", "cve_package_history", ["agent_id"])
    op.create_index("ix_cve_package_history_installed", "cve_package_history", ["installed_at"])


def downgrade():
    op.drop_table("cve_package_history")
