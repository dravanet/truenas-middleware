"""Add ML-DSA SSH host keys

Revision ID: dravanet_mldsa_keys
Revises: b412304844e1
Create Date: 2026-12-29 00:00:00.000000+00:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'dravanet_mldsa_keys'
down_revision = 'b412304844e1'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('services_ssh', schema=None) as batch_op:
        batch_op.add_column(sa.Column('ssh_host_mldsa44_ed25519_key', sa.TEXT(), nullable=True))
        batch_op.add_column(sa.Column('ssh_host_mldsa44_ed25519_key_pub', sa.TEXT(), nullable=True))


def downgrade():
    with op.batch_alter_table('services_ssh', schema=None) as batch_op:
        batch_op.drop_column('ssh_host_mldsa44_ed25519_key_pub')
        batch_op.drop_column('ssh_host_mldsa44_ed25519_key')
