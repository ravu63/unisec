"""List of packages."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0004", "0003"


def upgrade():
    op.add_column("assets", sa.Column("components", sa.JSON))
    op.add_column("assets", sa.Column("components_at", sa.DateTime))
