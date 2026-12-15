"""Remember successfully imported CVE feeds across portal restarts."""
import sqlalchemy as sa
from alembic import op

revision = "20261215_00"
down_revision = "20261213_05"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "cve_feed_state",
        sa.Column("release", sa.String(), primary_key=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("package_count", sa.Integer(), nullable=False),
    )


def downgrade():
    op.drop_table("cve_feed_state")
