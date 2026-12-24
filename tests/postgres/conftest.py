"""Fixtures of the tests that run on a real PostgreSQL (``tests/postgres_database.py``)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from tests.postgres_database import alembic, throwaway_database


@pytest_asyncio.fixture
async def empty_database() -> AsyncIterator[URL]:
    """A database with nothing in it."""
    async with throwaway_database() as url:
        yield url


@pytest.fixture(scope="session")
def migrated_template() -> Iterator[URL]:
    """A database at the newest revision, migrated once and copied for each test."""
    with asyncio.Runner() as runner:
        made = throwaway_database()
        url = runner.run(made.__aenter__())
        try:
            alembic(url, "upgrade", "head")
            yield url
        finally:
            runner.run(made.__aexit__(None, None, None))


@pytest_asyncio.fixture
async def engine(migrated_template: URL) -> AsyncIterator[AsyncEngine]:
    """An engine on a migrated database of the test's own."""
    async with throwaway_database(migrated_template) as url:
        engine = create_async_engine(url)
        try:
            yield engine
        finally:
            await engine.dispose()


@pytest.fixture
def factory(engine: AsyncEngine) -> Any:
    """The session factory the app has, over that database."""
    return async_sessionmaker(engine, expire_on_commit=False)
