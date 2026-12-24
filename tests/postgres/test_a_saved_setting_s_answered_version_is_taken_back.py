"""The version a save answers with is the one the next save of that key is taken over.

PostgreSQL gives ``updated_at`` in microseconds and in a zone of its own; the
answer carries it as JSON text, and the text sent back must name the same
moment. The router and the statements are the app's own.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import FastAPI

from app.services import settings_service as svc

KEY = "core.llm.expert_max_tokens"


@pytest.fixture(autouse=True)
def _alone(monkeypatch: pytest.MonkeyPatch) -> None:
    """The audit and the advice read the app's own database, which is not this one."""
    monkeypatch.setattr(svc, "_audit", AsyncMock())
    monkeypatch.setattr("app.api.v1.settings.audit_record", AsyncMock())
    for name in ("_agent_warnings", "_mapping_warnings"):
        monkeypatch.setattr(f"app.api.v1.settings.{name}", AsyncMock(return_value={}))
    monkeypatch.setattr("app.api.v1.settings._unprobed_models_in", AsyncMock(return_value=[]))


def _client(factory: Any) -> httpx.AsyncClient:
    """The settings routes, each request on a session of its own, as an administrator."""
    from app.api.v1.settings import router
    from app.database import get_db
    from app.deps import require_admin, require_admin_session

    async def _db() -> Any:
        async with factory() as session:
            yield session

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    for guard in (require_admin, require_admin_session):
        app.dependency_overrides[guard] = lambda: MagicMock(id=None)
    app.dependency_overrides[get_db] = _db
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def _save(client: httpx.AsyncClient, value: Any, version: str | None) -> httpx.Response:
    return await client.patch(
        "/api/v1/settings", json={"changes": {KEY: value}, "versions": {KEY: version}}
    )


@pytest.mark.asyncio
async def test_each_save_is_taken_over_the_version_the_last_one_answered(factory: Any) -> None:
    async with _client(factory) as client:
        version = None
        for value in (4096, 2048, 2048, None, 1024):
            answer = await _save(client, value, version)
            assert answer.status_code == 200, answer.text
            version = answer.json()["versions"][KEY]
            served = (await client.get("/api/v1/settings")).json()["values"][KEY]["updated_at"]
            assert version == served
            assert (version is None) == (value is None)


@pytest.mark.asyncio
async def test_a_save_over_a_version_somebody_else_has_moved_is_refused(factory: Any) -> None:
    async with _client(factory) as client:
        mine = (await _save(client, 4096, None)).json()["versions"][KEY]
        theirs = (await _save(client, 2048, mine)).json()["versions"][KEY]
        assert theirs != mine
        refused = await _save(client, 1024, mine)
        assert refused.status_code == 409, refused.text
        assert KEY in refused.json()["errors"]
