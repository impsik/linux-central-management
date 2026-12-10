"""Store the fleet CVE patch policy and its latest decision report."""

import sqlalchemy as sa
from alembic import op

revision = "20261210_00"
down_revision = "20261205_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("host_packages", sa.Column("source_name", sa.String(255)))
    op.add_column("host_packages", sa.Column("source_version", sa.String(255)))
    policy = op.create_table(
        "cve_patch_policy",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("app_users.id", ondelete="SET NULL")),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("timezone", sa.String(64), nullable=False),
        sa.Column("night_time", sa.String(5), nullable=False),
        sa.Column("immediate_score", sa.Integer(), nullable=False),
        sa.Column("apply_agent_ids", sa.JSON(), nullable=False),
        sa.Column("excluded_agent_ids", sa.JSON(), nullable=False),
        sa.Column("excluded_cves", sa.JSON(), nullable=False),
        sa.Column("next_scan_at", sa.DateTime(timezone=True)),
        sa.Column("report", sa.JSON(), nullable=False),
    )
    op.bulk_insert(policy, [{
        "id": 1, "mode": "dry-run", "revision": 1, "timezone": "Europe/Tallinn",
        "night_time": "02:00", "immediate_score": 9, "apply_agent_ids": [],
        "excluded_agent_ids": [], "excluded_cves": [], "report": {},
    }])


def downgrade():
    op.drop_table("cve_patch_policy")
    op.drop_column("host_packages", "source_version")
    op.drop_column("host_packages", "source_name")
