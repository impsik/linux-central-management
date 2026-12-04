"""Track the signing key pinned by self-updating agents."""
from alembic import op
import sqlalchemy as sa

revision = '20261119_00'
down_revision = '20260914_01'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('hosts', sa.Column('agent_update_key', sa.String(64), nullable=True))


def downgrade():
    op.drop_column('hosts', 'agent_update_key')
