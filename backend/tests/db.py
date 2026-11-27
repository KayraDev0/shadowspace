"""Database fixtures: migrate `shadowspace_test` once, roll every test back."""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.ext.asyncio import async_sessionmaker as sessionmaker_type
from sqlalchemy.pool import NullPool

from alembic import command
from app.core.config import get_settings

ALEMBIC_INI = Path(__file__).parents[1] / "alembic.ini"


@pytest.fixture(scope="session")
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    url = settings.effective_test_database_url
    name = make_url(url).database or ""
    if not name.endswith("_test"):
        pytest.fail("refusing to run: the test database name must end with _test")

    config = Config(str(ALEMBIC_INI))
    config.attributes["database_url"] = url
    # Alembic runs its own event loop, so keep it off this one.
    await asyncio.to_thread(command.upgrade, config, "head")

    engine = create_async_engine(url, poolclass=NullPool)
    yield engine
    await engine.dispose()


@pytest.fixture
async def db_connection(db_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    async with db_engine.connect() as connection:
        transaction = await connection.begin()
        try:
            yield connection
        finally:
            await transaction.rollback()


@pytest.fixture
def db_sessions(db_connection: AsyncConnection) -> sessionmaker_type[AsyncSession]:
    # `commit()` inside the code under test only releases a savepoint.
    return sessionmaker_type(
        bind=db_connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
    )
