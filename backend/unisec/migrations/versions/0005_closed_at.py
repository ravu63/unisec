"""When a finding was closed."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0005", "0004"


def upgrade():
    op.add_column("findings", sa.Column("closed_at", sa.DateTime))
    # the last scan that saw it is the best that older data can tell
    op.execute("UPDATE findings SET closed_at = last_seen WHERE status IN ('fixed', 'accepted_risk', 'false_positive')")
