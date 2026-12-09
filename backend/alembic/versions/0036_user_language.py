"""Keep each user's interface language.

Revision ID: 0036
Revises: 0035
Create Date: 2026-12-06
"""
from alembic import op


revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None

downtime = False


def upgrade() -> None:
    op.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS language VARCHAR(35)")


def downgrade() -> None:
    op.drop_column("users", "language")
