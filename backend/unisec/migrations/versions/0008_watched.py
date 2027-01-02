"""Packages whose updates are looked at every day."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0008", "0007"


def upgrade():
    op.create_table(
        "watched",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("package", sa.String(300), nullable=False, unique=True),
        sa.Column("version", sa.String(300)),
        sa.Column("seen", sa.String(300)),
        sa.Column("result", sa.String(500)),
        sa.Column("malware", sa.String(300)),
        sa.Column("check_id", sa.Integer),
        sa.Column("error", sa.Text),
        sa.Column("failures", sa.Integer, nullable=False),
        sa.Column("told", sa.Text),
        sa.Column("requested_by", sa.String(200), nullable=False),
        sa.Column("authorization_note", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("checked_at", sa.DateTime),
        sa.Column("next_check_at", sa.DateTime, nullable=False))
