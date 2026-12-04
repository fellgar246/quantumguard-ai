"""Engine lifetime and transaction boundaries for the API."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import MetaData, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.settings import Settings


class Base(DeclarativeBase):
    metadata = MetaData(schema="quantumguard")


class Database:
    def __init__(self, settings: Settings) -> None:
        self.engine = create_engine(
            settings.database_url(),
            connect_args={"connect_timeout": 2, "options": "-c timezone=UTC"},
            hide_parameters=True,
            pool_pre_ping=True,
            pool_timeout=2,
        )
        self.sessions = sessionmaker(self.engine)

    @contextmanager
    def transaction(self) -> Iterator[Session]:
        """Commit on success and roll back and close on error."""
        with self.sessions.begin() as session:
            yield session

    def is_ready(self) -> bool:
        try:
            with self.engine.connect() as connection:
                connection.execute(text("SET LOCAL statement_timeout = '2s'"))
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return False
        return True
