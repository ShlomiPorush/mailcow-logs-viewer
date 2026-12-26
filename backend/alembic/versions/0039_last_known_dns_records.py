"""Keep the last DNS records each domain is known to have had.

Revision ID: 0039
Revises: 0038
Create Date: 2026-12-25
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None

downtime = False


def upgrade() -> None:
    bind = op.get_bind()
    columns = {c["name"] for c in sa.inspect(bind).get_columns("domain_dns_checks")}
    if "last_known_records" not in columns:
        op.add_column("domain_dns_checks", sa.Column("last_known_records", postgresql.JSONB))


def downgrade() -> None:
    op.drop_column("domain_dns_checks", "last_known_records")
