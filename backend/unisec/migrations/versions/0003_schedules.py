"""Automatic scans."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0003", "0002"


def upgrade():
    op.add_column("assets", sa.Column("schedule", sa.String(16)))
    op.add_column("assets", sa.Column("next_scan_at", sa.DateTime))
