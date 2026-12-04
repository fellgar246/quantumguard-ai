"""PostgreSQL migrations using validated settings and transactional DDL."""

from alembic import context
from sqlalchemy import Connection

from app.database import Base, Database
from app.settings import Settings


def run_with_connection(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        include_schemas=True,
        transactional_ddl=True,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    context.configure(dialect_name="postgresql", transactional_ddl=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    provided = context.config.attributes.get("connection")
    if isinstance(provided, Connection):
        run_with_connection(provided)
    else:
        database = Database(Settings.from_env())
        try:
            with database.engine.connect() as connection:
                run_with_connection(connection)
        finally:
            database.engine.dispose()
