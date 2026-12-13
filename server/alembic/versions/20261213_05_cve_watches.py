"""Per-CVE monitoring, independent of the fleet-wide scoring policy."""
import sqlalchemy as sa
from alembic import op

revision = "20261213_05"
down_revision = "20261213_04"
branch_labels = depends_on = None


def upgrade():
    op.create_table("cve_watches",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("cve", sa.String(40), nullable=False, unique=True),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("app_users.id", ondelete="SET NULL")),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("config", sa.JSON, nullable=False),
        sa.Column("states", sa.JSON, nullable=False),
        sa.Column("next_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False))


def downgrade():
    op.drop_table("cve_watches")
