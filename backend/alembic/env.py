import sys
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, pool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings   # noqa: E402
from app.models import Base       # noqa: E402
from app.database import SCHEMA_LOCK_TIMEOUT  # noqa: E402

config = context.config

target_metadata = Base.metadata


def get_url() -> str:
    return (
        context.get_x_argument(as_dictionary=True).get("db_url")
        or config.get_main_option("sqlalchemy.url")
        or settings.database_url
    )


def run_migrations_offline() -> None:
    context.configure(
        url=get_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def pending_revisions() -> list:
    current_heads = context.get_context().get_current_heads()
    return list(reversed(list(context.script.iterate_revisions("head", current_heads, implicit_base=True))))


def run_migrations_online() -> None:
    progress = config.attributes.get("progress")
    reporting = {} if progress is None else {"on_version_apply": progress.applied}
    connectable = create_engine(get_url(), poolclass=pool.NullPool,
                                connect_args={"options": f"-c timezone=UTC -c lock_timeout={SCHEMA_LOCK_TIMEOUT}"})
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, **reporting)
        with context.begin_transaction():
            if progress is not None:
                progress.begin(pending_revisions())
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
