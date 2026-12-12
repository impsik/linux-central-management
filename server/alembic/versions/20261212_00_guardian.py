"""Policy options, advisory cache, confirmed additional fixes and daily summaries."""
import sqlalchemy as sa
from alembic import op

revision = "20261212_00"
down_revision = "20261210_00"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("cve_patch_policy", sa.Column("options", sa.JSON, nullable=False, server_default="{}"))
    op.create_table("policy_advisories",
                    sa.Column("cve", sa.String(64), primary_key=True),
                    sa.Column("data", sa.JSON, nullable=False),
                    sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("verified_related_fixes",
                    sa.Column("id", sa.Uuid(), primary_key=True),
                    sa.Column("run_id", sa.Uuid(), sa.ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("cve", sa.String(64), nullable=False),
                    sa.UniqueConstraint("run_id", "cve"))
    op.create_table("policy_summaries",
                    sa.Column("day", sa.String(10), primary_key=True),
                    sa.Column("data", sa.JSON, nullable=False),
                    sa.Column("delivery", sa.JSON, nullable=False))


def downgrade():
    op.drop_table("policy_summaries")
    op.drop_table("verified_related_fixes")
    op.drop_table("policy_advisories")
    op.drop_column("cve_patch_policy", "options")
