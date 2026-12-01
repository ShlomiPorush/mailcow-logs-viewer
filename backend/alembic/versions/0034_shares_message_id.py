"""Mark the deliveries whose Message-ID another delivery has.

Revision ID: 0034
Revises: 0033
Create Date: 2026-12-01
"""
from alembic import op


revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None

downtime = True


def upgrade() -> None:
    op.execute("ALTER TABLE message_correlations "
               "ADD COLUMN IF NOT EXISTS shares_message_id BOOLEAN NOT NULL DEFAULT false")
    op.execute("""
        UPDATE message_correlations SET shares_message_id = true
        WHERE NOT shares_message_id AND message_id IN (
            SELECT message_id FROM message_correlations
            WHERE message_id <> ''
            GROUP BY message_id
            HAVING count(*) > 1
        )
    """)


def downgrade() -> None:
    op.drop_column("message_correlations", "shares_message_id")
