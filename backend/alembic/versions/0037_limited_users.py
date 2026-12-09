"""Limit a user to their own mail (issue #656).

Adds users.limit_to, the addresses and domains a limited user may see, and
lets the access check accept limited.

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-09
"""
from alembic import op


revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None

downtime = True

ACCESS_BEFORE = "access IN ('admin', 'operator', 'viewer', 'custom')"
ACCESS_AFTER = "access IN ('admin', 'operator', 'viewer', 'custom', 'limited')"


def upgrade() -> None:
    op.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS limit_to TEXT")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_access")
    op.create_check_constraint("ck_users_access", "users", ACCESS_AFTER)


def downgrade() -> None:
    op.execute("DELETE FROM users WHERE access = 'limited'")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_access")
    op.create_check_constraint("ck_users_access", "users", ACCESS_BEFORE)
    op.drop_column("users", "limit_to")
