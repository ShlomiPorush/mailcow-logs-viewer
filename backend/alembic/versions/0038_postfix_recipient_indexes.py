"""Index the Postfix lines by their plus-free recipient and by the recipient's domain.

Revision ID: 0038
Revises: 0037
Create Date: 2026-12-10
"""
from alembic import op
import sqlalchemy as sa


revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None

downtime = True

ADDRESS_DOMAIN_PATTERN = '@([^@]*)$'
PLUS_TAG_PATTERN = r'^([^@+]*)\+[^@]*(@[^@]*)$'
RECIPIENT = sa.column("recipient")
INDEXES = {
    "idx_postfix_recipient_plus_free": sa.func.regexp_replace(sa.func.lower(RECIPIENT), PLUS_TAG_PATTERN, r'\1\2'),
    "idx_postfix_recipient_domain": sa.func.lower(sa.func.substring(RECIPIENT, ADDRESS_DOMAIN_PATTERN)),
}


def upgrade() -> None:
    for name, expression in INDEXES.items():
        op.create_index(name, "postfix_logs", [expression], postgresql_where=RECIPIENT.isnot(None), if_not_exists=True)
    op.execute("ANALYZE postfix_logs")


def downgrade() -> None:
    for name in INDEXES:
        op.drop_index(name, table_name="postfix_logs", if_exists=True)
