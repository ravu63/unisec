"""Whether somebody was told about a failed automatic scan."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0006", "0005"


def upgrade():
    op.add_column("scans", sa.Column("told", sa.Boolean))
    op.execute("UPDATE scans SET told = TRUE")  # no messages about the past
