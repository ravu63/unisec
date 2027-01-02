"""Trust checks that were started in the dashboard."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0007", "0006"


def upgrade():
    op.create_table(
        "trust_checks",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("target", sa.String(2000), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("requested_by", sa.String(200), nullable=False),
        sa.Column("authorization_note", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
        sa.Column("error", sa.Text),
        sa.Column("result", sa.String(200)),
        sa.Column("details", sa.JSON))
