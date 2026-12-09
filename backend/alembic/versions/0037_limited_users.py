"""Keep the addresses and domains a limited user may see, and index the Postfix alias delivery lines.

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-09
"""
from alembic import op
import sqlalchemy as sa


revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None

downtime = True

ACCESS_BEFORE = "access IN ('admin', 'operator', 'viewer', 'custom')"
ACCESS_AFTER = "access IN ('admin', 'operator', 'viewer', 'custom', 'limited')"
ALIAS_INDEX = "idx_postfix_alias_time"
ALIAS_WHERE = "message LIKE '%>, orig_to=<%'"


def upgrade() -> None:
    op.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS limit_to TEXT")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_access")
    op.create_check_constraint("ck_users_access", "users", ACCESS_AFTER)
    op.create_index(ALIAS_INDEX, "postfix_logs", ["time"], postgresql_where=sa.text(ALIAS_WHERE), if_not_exists=True)


def downgrade() -> None:
    op.drop_index(ALIAS_INDEX, table_name="postfix_logs", if_exists=True)
    op.execute("UPDATE users SET access = 'viewer', disabled = true, auth_version = auth_version + 1 "
               "WHERE access = 'limited'")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_access")
    op.create_check_constraint("ck_users_access", "users", ACCESS_BEFORE)
    op.drop_column("users", "limit_to")
