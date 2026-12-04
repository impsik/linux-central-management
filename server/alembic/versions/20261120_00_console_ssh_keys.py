"""Store personal Console public-key slots."""
from alembic import op
import sqlalchemy as sa

revision = '20261120_00'
down_revision = '20261119_00'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('app_users', sa.Column('console_ssh_keys', sa.JSON(), nullable=False, server_default='{}'))


def downgrade():
    op.drop_column('app_users', 'console_ssh_keys')
