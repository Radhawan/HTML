from alembic import context

from app import crypto, models
from app.db import engine


def render_item(kind, obj, ctx):
    """Encrypted columns are plain binary for the database."""
    if kind == "type" and isinstance(obj, crypto.EncryptedBytes):
        return "sa.LargeBinary()"
    return False


def run() -> None:
    with engine().connect() as c:
        context.configure(connection=c, target_metadata=models.Base.metadata, render_item=render_item, render_as_batch=c.dialect.name == "sqlite",
                          compare_type=lambda ctx, ic, mc, it, mt: False if isinstance(mt, crypto.EncryptedBytes) else None)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("offline mode is not supported")
run()
