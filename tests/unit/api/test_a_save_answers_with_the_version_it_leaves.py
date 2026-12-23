"""A save answers, per applied key, with the version it leaves the stored row at.

The console sends that version with the next edit of the key, so the edit is
refused (409) exactly when somebody else has written the key since. Through
the real router, against an in-memory SQLite database (no async SQLite driver
is a dependency here, so the session's calls are awaited as an
``AsyncSession``'s are) and against PostgreSQL when one is reachable.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.models import RuntimeSetting
from app.services import settings_service as svc

PLAIN = "core.llm.expert_max_tokens"
OTHER = "core.static.capa.timeout_seconds"
SOURCES = "api.enrichment_sources"
ARMS = "core.llm.frontier.arms"
OLD = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

# How long the real-database check waits for a connection before it skips.
PG_CONNECT_SECONDS = 3


@compiles(postgresql.JSONB, "sqlite")
def _jsonb(element, compiler, **kw):  # noqa: ANN001, ANN202
    return "JSON"


class _Awaited:
    """An ORM ``Session``'s calls, awaited as ``AsyncSession``'s are."""

    def __init__(self, session: Session) -> None:
        self.session = session

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self.session.execute(statement, *args, **kwargs)

    def add(self, row: Any) -> None:
        self.session.add(row)

    async def delete(self, row: Any) -> None:
        self.session.delete(row)

    async def commit(self) -> None:
        self.session.commit()


@pytest.fixture(autouse=True)
def _alone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(svc, "_audit", AsyncMock())
    monkeypatch.setattr("app.api.v1.settings.audit_record", AsyncMock())
    monkeypatch.setattr("app.api.v1.settings._agent_warnings", AsyncMock(return_value={}))
    monkeypatch.setattr("app.api.v1.settings._mapping_warnings", AsyncMock(return_value={}))
    monkeypatch.setattr("app.api.v1.settings._unprobed_models_in", AsyncMock(return_value=[]))
    monkeypatch.setattr(svc.box, "is_available", lambda: True)
    fernet = Fernet(Fernet.generate_key())
    monkeypatch.setattr(svc.box, "encrypt", lambda value: fernet.encrypt(value.encode()).decode())
    monkeypatch.setattr(svc.box, "decrypt", lambda value: fernet.decrypt(value.encode()).decode())


def _client(db: Any) -> httpx.AsyncClient:
    from app.api.v1.settings import router
    from app.database import get_db
    from app.deps import require_admin, require_admin_session

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    admin = MagicMock(id=None)
    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[require_admin_session] = lambda: admin
    app.dependency_overrides[get_db] = lambda: db
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _on_sqlite(walk: Callable[[httpx.AsyncClient, Session], Awaitable[None]]) -> None:
    async def run(session: Session) -> None:
        async with _client(_Awaited(session)) as client:
            await walk(client, session)

    engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    RuntimeSetting.__table__.create(engine)
    with Session(engine, expire_on_commit=False) as session:
        asyncio.run(run(session))


async def _patch(client: httpx.AsyncClient, changes: dict[str, Any], versions: Any = None) -> Any:
    return await client.patch(
        "/api/v1/settings", json={"changes": changes, "versions": versions or {}}
    )


def _age(session: Session, key: str) -> None:
    """Date a row back: SQLite's own clock counts whole seconds."""
    row = session.execute(select(RuntimeSetting).where(RuntimeSetting.key == key)).scalar_one()
    row.updated_at = OLD
    session.commit()
    session.expire_all()


async def _versions_walk(client: httpx.AsyncClient) -> None:
    """Save, send the answered version straight back, and clear."""
    first = await _patch(client, {PLAIN: 4096, OTHER: 90}, {PLAIN: None, OTHER: None})
    assert first.status_code == 200, first.text
    answered = first.json()["versions"]
    assert set(answered) == {PLAIN, OTHER}
    served = (await client.get("/api/v1/settings")).json()["values"]
    assert answered == {key: served[key]["updated_at"] for key in (PLAIN, OTHER)}
    assert all(answered.values())

    second = await _patch(client, {PLAIN: 2048}, {PLAIN: answered[PLAIN]})
    assert second.status_code == 200, second.text
    again = second.json()["versions"]
    third = await _patch(client, {PLAIN: None}, again)
    assert third.status_code == 200, third.text
    assert third.json()["versions"] == {PLAIN: None}
    fourth = await _patch(client, {PLAIN: 1024}, third.json()["versions"])
    assert fourth.status_code == 200, fourth.text


def test_an_answered_version_is_the_one_served_and_the_next_save_is_taken_over_it() -> None:
    _on_sqlite(lambda client, _session: _versions_walk(client))


def test_a_row_the_save_does_not_change_answers_with_the_version_it_has() -> None:
    async def walk(client: httpx.AsyncClient, session: Session) -> None:
        await _patch(client, {PLAIN: 4096})
        _age(session, PLAIN)
        served = (await client.get("/api/v1/settings")).json()["values"][PLAIN]["updated_at"]
        assert served.startswith("2026-01-02T03:04:05")
        same = (await _patch(client, {PLAIN: 4096})).json()["versions"]
        assert same == {PLAIN: served}
        moved = (await _patch(client, {PLAIN: 2048}, same)).json()["versions"]
        assert moved[PLAIN] != served

    _on_sqlite(walk)


@pytest.mark.parametrize(
    ("key", "name", "entry"),
    [
        pytest.param(SOURCES, "virustotal", {"label": "One"}, id="an-enrichment-source"),
        pytest.param(ARMS, "one", {"model": "m"}, id="a-frontier-arm"),
        pytest.param(
            "core.mcp.servers",
            "one",
            {"transport": "stdio", "command": "run"},
            id="a-tool-server",
        ),
    ],
)
def test_a_credential_somebody_else_replaced_moves_the_version(
    key: str, name: str, entry: dict[str, Any]
) -> None:
    field = "auth_token" if key == "core.mcp.servers" else "api_key"

    async def walk(client: httpx.AsyncClient, session: Session) -> None:
        mine = await _patch(client, {key: {name: {**entry, field: uuid.uuid4().hex}}})
        assert mine.status_code == 200, mine.text
        _age(session, key)
        served = (await client.get("/api/v1/settings")).json()["values"][key]
        version = {key: served["updated_at"]}

        theirs = await _patch(client, {key: {name: {**entry, field: uuid.uuid4().hex}}})
        assert theirs.status_code == 200, theirs.text
        assert theirs.json()["versions"] != version

        over = await _patch(client, {key: {name: {**entry, field: uuid.uuid4().hex}}}, version)
        assert over.status_code == 409, over.text
        assert list(over.json()["errors"]) == [key]

    _on_sqlite(walk)


def test_the_versions_are_read_before_the_commit() -> None:
    """A save that lands right after the commit is never answered as this one's."""

    async def walk(client: httpx.AsyncClient, session: Session) -> None:
        await _patch(client, {PLAIN: 4096})
        _age(session, PLAIN)
        commit = session.commit

        def and_somebody_else() -> None:
            commit()
            session.execute(
                text("UPDATE runtime_settings SET updated_at = '2030-01-01 00:00:00.000000'")
            )
            commit()
            session.expire_all()

        session.commit = and_somebody_else  # type: ignore[method-assign]
        answered = (await _patch(client, {PLAIN: 2048})).json()["versions"]
        session.commit = commit  # type: ignore[method-assign]
        assert not answered[PLAIN].startswith("2030")
        assert (await _patch(client, {PLAIN: 1024}, answered)).status_code == 409

    _on_sqlite(walk)


def test_the_rows_read_after_a_write_hold_the_time_the_database_gave_them() -> None:
    """An ``AsyncSession`` cannot load a column on access, so the read must bring it."""

    async def walk(client: httpx.AsyncClient, session: Session) -> None:
        await _patch(client, {PLAIN: 4096})
        _age(session, PLAIN)
        service = svc.SettingsService(_Awaited(session))  # type: ignore[arg-type]
        (row,) = await service._rows()
        row.value = 2048
        session.add(RuntimeSetting(key=OTHER, value=90, is_secret=False))
        rows = await service._rows()
        assert {row.key for row in rows} == {PLAIN, OTHER}
        assert [inspect(row).unloaded for row in rows] == [set(), set()]
        assert all(row.updated_at.replace(tzinfo=UTC) != OLD for row in rows)

    _on_sqlite(walk)


def test_an_import_answers_with_the_versions_too() -> None:
    async def walk(client: httpx.AsyncClient, _session: Session) -> None:
        answer = await client.post(
            "/api/v1/settings/import",
            json={"format": "malspark-settings/3", "values": {PLAIN: 4096}},
        )
        assert answer.status_code == 200, answer.text
        served = (await client.get("/api/v1/settings")).json()["values"]
        assert answer.json()["versions"] == {PLAIN: served[PLAIN]["updated_at"]}

    _on_sqlite(walk)


@pytest.mark.asyncio
async def test_postgres_takes_an_answered_version_back() -> None:
    """The same walk over a temporary table, which hides the stored one for this connection."""
    pytest.importorskip("asyncpg")
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.config import get_settings

    engine = create_async_engine(get_settings().database_url)
    try:
        try:
            conn = await asyncio.wait_for(engine.connect(), timeout=PG_CONNECT_SECONDS)
        except Exception as exc:  # noqa: BLE001 — any failure to reach it is a skip
            pytest.skip(
                f"no PostgreSQL reachable at the configured DATABASE_URL ({type(exc).__name__})"
            )
        try:
            await conn.execute(
                text(
                    "CREATE TEMPORARY TABLE runtime_settings (key varchar(255) PRIMARY KEY, "
                    "value jsonb NOT NULL, is_secret boolean NOT NULL, updated_by uuid, "
                    "updated_at timestamptz NOT NULL DEFAULT now())"
                )
            )
            await conn.commit()
            async with (
                AsyncSession(bind=conn, expire_on_commit=False) as session,
                _client(session) as client,
            ):
                await _versions_walk(client)
        finally:
            await conn.close()
    finally:
        await engine.dispose()
