"""The real app over a database of the test's own, whichever database it is.

:func:`point_the_app_at` hands every place the app opens a session the test's
session factory, so a test drives ``create_app()`` with its own dependencies,
services and tokens and replaces none of them. :func:`sqlite_factory` is such a
factory over an in-memory SQLite database; ``tests/postgres`` passes one over
a real PostgreSQL. The other stores (Redis, the object store) are pointed at a
port nothing listens on: a test never reaches the ones a developer's machine
runs.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

# Port 1 answers no client; a connection to it is refused at once.
UNREACHABLE_REDIS = "redis://127.0.0.1:1/0"
UNREACHABLE_MINIO = "127.0.0.1:1"


@compiles(postgresql.JSONB, "sqlite")
def _jsonb(element: Any, compiler: Any, **kw: Any) -> str:
    return "JSON"


@compiles(postgresql.INET, "sqlite")
def _inet(element: Any, compiler: Any, **kw: Any) -> str:
    return "TEXT"


class _Connection:
    """A synchronous connection's calls, awaited as ``AsyncConnection``'s are."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection
        self.dialect = connection.dialect

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return self._connection.execute(*args, **kwargs)

    async def begin(self) -> _Transaction:
        return _Transaction(self._connection.begin_nested())


class _Transaction:
    def __init__(self, transaction: Any) -> None:
        self._transaction = transaction

    async def rollback(self) -> None:
        self._transaction.rollback()


class _Engine:
    """A synchronous engine's ``connect``, as an ``AsyncEngine``'s."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine
        self.dialect = engine.dialect

    @asynccontextmanager
    async def connect(self) -> Any:
        with self._engine.connect() as connection:
            yield _Connection(connection)


class AwaitedSession:
    """An ORM ``Session``'s calls, awaited as ``AsyncSession``'s are.

    No asynchronous SQLite driver is among the dependencies, and the rows, the
    statements and the filters under test are the same either way.
    """

    def __init__(self, engine: sa.Engine) -> None:
        self.sync_session = Session(engine, expire_on_commit=False)
        self.bind = _Engine(engine)

    async def __aenter__(self) -> AwaitedSession:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.sync_session.close()

    def get_bind(self) -> Any:
        return self.sync_session.get_bind()

    def add(self, row: Any) -> None:
        self.sync_session.add(row)

    def add_all(self, rows: Any) -> None:
        self.sync_session.add_all(rows)

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return self.sync_session.execute(*args, **kwargs)

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        return self.sync_session.scalar(*args, **kwargs)

    async def get(self, *args: Any, **kwargs: Any) -> Any:
        return self.sync_session.get(*args, **kwargs)

    async def delete(self, row: Any) -> None:
        self.sync_session.delete(row)

    async def flush(self) -> None:
        self.sync_session.flush()

    async def refresh(self, row: Any, *args: Any, **kwargs: Any) -> None:
        self.sync_session.refresh(row, *args, **kwargs)

    async def commit(self) -> None:
        self.sync_session.commit()

    async def rollback(self) -> None:
        self.sync_session.rollback()

    async def close(self) -> None:
        self.sync_session.close()


def sqlite_factory() -> Callable[[], AwaitedSession]:
    """A session factory over a new in-memory SQLite database holding every table."""
    import app.models  # noqa: F401 — every table is registered on ``Base``
    from app.database import Base

    engine = sa.create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @sa.event.listens_for(engine, "connect")
    def _locks(connection: Any, _record: Any) -> None:
        # One connection serves every session here, so a lock on it is always free.
        connection.create_function("pg_advisory_xact_lock", 1, lambda _key: None)
        connection.create_function("hashtextextended", 2, lambda text, _seed: hash(text))

    tables = sa.MetaData()
    for table in Base.metadata.sorted_tables:
        for column in table.to_metadata(tables).columns:
            # PostgreSQL reads the default "now()" as the moment; SQLite would store the word.
            if getattr(column.server_default, "arg", None) == "now()":
                column.server_default = sa.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
    tables.create_all(engine)
    return lambda: AwaitedSession(engine)


def point_the_app_at(monkeypatch: pytest.MonkeyPatch, factory: Callable[[], Any]) -> None:
    """Every session the app opens comes from ``factory``, and no other store is reachable."""
    from app import database
    from app.api import ws  # noqa: F401 — holds the factory by name
    from app.config import settings
    from app.runtime_config import runtime_config
    from app.services import audit  # noqa: F401 — holds the factory by name
    from app.services.settings_service import core_settings_cache

    shipped = database.async_session_factory
    for name, module in list(sys.modules.items()):
        if name.startswith("app.") and getattr(module, "async_session_factory", None) is shipped:
            monkeypatch.setattr(module, "async_session_factory", factory)
    monkeypatch.setattr(runtime_config, "_factory", factory)
    monkeypatch.setattr(runtime_config, "_cache", {})
    monkeypatch.setattr(runtime_config, "_loaded_at", None)
    monkeypatch.setattr(runtime_config, "_resolved", {})
    monkeypatch.setattr(settings, "redis_url", UNREACHABLE_REDIS)
    monkeypatch.setattr(settings, "minio_endpoint", UNREACHABLE_MINIO)
    monkeypatch.setattr(core_settings_cache, "_cached", None)
    monkeypatch.setattr(core_settings_cache, "_loaded_at", None)


# What :func:`served_routes` says in place of a method for a WebSocket route.
WEBSOCKET = "WEBSOCKET"


def _path(route: Any) -> str:
    # FastAPI's own view of an included WebSocket route says no path; the route it wraps does.
    wrapped = getattr(route, "starlette_route", None) or getattr(route, "original_route", None)
    return str(route.path or wrapped.path)


def served_routes(app: Any) -> set[tuple[str, str]]:
    """Every ``(method, path)`` of the app's route table, a route without methods as a WebSocket.

    A router the app includes is read route by route, whether the installed
    FastAPI flattens it on inclusion or keeps it whole.
    """
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:
        routes: Any = app.routes
    else:
        routes = iter_route_contexts(app.routes)
    return {
        (method, _path(route))
        for route in routes
        for method in (getattr(route, "methods", None) or {WEBSOCKET})
        if method != "HEAD"
    }


def bearer(user: Any) -> dict[str, str]:
    """The header a signed-in ``user`` sends: a token minted as the login mints it."""
    from app.auth.jwt import create_access_token, session_claims

    return {"Authorization": f"Bearer {create_access_token(session_claims(user))}"}
