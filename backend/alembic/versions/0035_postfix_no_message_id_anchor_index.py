"""Index only the Postfix cleanup lines that start a message without a Message-ID.

Revision ID: 0035
Revises: 0034
Create Date: 2026-12-01
"""
from alembic import op
import sqlalchemy as sa


revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None

downtime = True

INDEX = "idx_postfix_no_message_id_anchor"
WHERE = ("message_id IS NULL AND program LIKE '%/cleanup' AND queue_id IS NOT NULL "
         "AND message ~ '^[0-9A-F]+: message-id='")
OLD_INDEX = "idx_postfix_cleanup_no_message_id"
OLD_WHERE = "message_id IS NULL AND program LIKE '%/cleanup'"


def upgrade() -> None:
    op.create_index(INDEX, "postfix_logs", ["time"], postgresql_where=sa.text(WHERE), if_not_exists=True)
    op.drop_index(OLD_INDEX, table_name="postfix_logs", if_exists=True)


def downgrade() -> None:
    op.create_index(OLD_INDEX, "postfix_logs", ["time"], postgresql_where=sa.text(OLD_WHERE))
    op.drop_index(INDEX, table_name="postfix_logs")
