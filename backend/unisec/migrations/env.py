"""Run by unisec.db.init_db, which passes the connection and owns the transaction."""
from alembic import context

from unisec.db import Base

context.configure(connection=context.config.attributes["connection"], target_metadata=Base.metadata, render_as_batch=True)
context.run_migrations()
