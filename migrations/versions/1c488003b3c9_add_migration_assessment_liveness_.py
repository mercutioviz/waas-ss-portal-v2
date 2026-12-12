"""add migration assessment liveness columns

Revision ID: 1c488003b3c9
Revises: b84f1e6c0a27
Create Date: 2026-12-11 22:29:04.282087

Autogenerate also proposed changes to `log_pulls`, `template_applications` and
`waas_accounts` — pre-existing drift between the models and the live schema
that has nothing to do with this feature. Those are stripped out deliberately
rather than carried along: rewriting unrelated tables under a migration named
for this one is how an unrelated outage gets attributed to the wrong change,
and `template_applications` in particular would have dropped and recreated two
foreign keys. The drift is real and worth addressing in its own migration.

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '1c488003b3c9'
down_revision = 'b84f1e6c0a27'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('migration_assessments', schema=None) as batch_op:
        batch_op.add_column(sa.Column('liveness_data', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('liveness_at', sa.DateTime(), nullable=True))


def downgrade():
    with op.batch_alter_table('migration_assessments', schema=None) as batch_op:
        batch_op.drop_column('liveness_at')
        batch_op.drop_column('liveness_data')
