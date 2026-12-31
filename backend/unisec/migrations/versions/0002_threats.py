"""What is known about attacks on each CVE."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0002", "0001"


def upgrade():
    op.create_table("threats", sa.Column("cve", sa.String(64), primary_key=True), sa.Column("exploited_since", sa.String(10)),
                    sa.Column("epss", sa.Double), sa.Column("checked_at", sa.DateTime, nullable=False))
