"""Only a record of a consumed refresh token proves it was used twice.

* A sign-in or a refresh sets the refresh cookie only when the store took the
  token's id; without the store the access token still signs the caller in.
* An id the store has no record of (it was never stored, or the store came back
  empty) is refused with 401, and no session or key of the account is touched.
* A consumed id keeps its record for the rest of the token's lifetime, so a
  replay after the grace window still revokes the account's sessions.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import fakeredis
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import auth as auth_module
from app.api.v1.auth import REFRESH_COOKIE
from app.auth import throttle
from app.auth.jwt import create_refresh_token, session_claims
from app.auth.password import hash_password
from app.database import get_db
from app.deps import get_current_user
from app.runtime_config import API_DEFAULTS
from tests.credential_shapes import password

CURRENT_PASSWORD = password(variant=2)
NEW_PASSWORD = password()
REFRESH_LIFETIME_S = API_DEFAULTS["jwt_refresh_token_expire_days"] * 86400


class _FakeRuntimeConfig:
    async def get(self, name: str) -> Any:
        return API_DEFAULTS[name]


class _Store:
    """The throttle's Redis: it can be down, and it can come back empty."""

    def __init__(self) -> None:
        self.server = fakeredis.FakeServer()
        self.down = False

    async def connect(self) -> Any | None:
        if self.down:
            await throttle._mark_down(ConnectionError())
            return None
        throttle._mark_up()
        return fakeredis.FakeAsyncRedis(server=self.server, decode_responses=True)

    def run(self, use: Callable[[Any], Awaitable[Any]]) -> Any:
        async def _go() -> Any:
            return await use(fakeredis.FakeAsyncRedis(server=self.server, decode_responses=True))

        return asyncio.run(_go())

    def empty(self) -> None:
        self.run(lambda r: r.flushall())


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    user = SimpleNamespace(
        id=uuid.uuid4(),
        email="analyst@example.com",
        full_name="Analyst",
        role="analyst",
        is_active=True,
        created_at=datetime.now(UTC),
        hashed_password=hash_password(CURRENT_PASSWORD),
        token_generation=0,
    )
    store = _Store()
    actions: list[str] = []

    async def _record(action: str, **_kwargs: Any) -> None:
        actions.append(action)

    async def _revoke_sessions(_db: Any, _user_id: uuid.UUID) -> None:
        user.token_generation += 1

    async def _client_ip(_request: Any) -> str:
        return "198.51.100.1"

    monkeypatch.setattr(throttle, "_redis", store.connect)
    monkeypatch.setattr(throttle, "runtime_config", _FakeRuntimeConfig())
    monkeypatch.setattr(auth_module, "runtime_config", _FakeRuntimeConfig())
    monkeypatch.setattr(auth_module.audit, "record", _record)
    monkeypatch.setattr(auth_module, "revoke_sessions", _revoke_sessions)
    monkeypatch.setattr(auth_module, "revoke_api_keys", AsyncMock(return_value=0))
    monkeypatch.setattr(auth_module, "request_client_ip", _client_ip)

    row = MagicMock()
    row.scalar_one_or_none.return_value = user
    db = MagicMock(
        execute=AsyncMock(return_value=row),
        flush=AsyncMock(),
        refresh=AsyncMock(),
        commit=AsyncMock(),
    )
    app = FastAPI()
    app.include_router(auth_module.router, prefix="/api/v1")
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: user
    client = TestClient(app, base_url="https://testserver")
    return SimpleNamespace(user=user, store=store, actions=actions, client=client)


def _login(world: SimpleNamespace) -> Any:
    return world.client.post(
        "/api/v1/auth/login", json={"email": world.user.email, "password": CURRENT_PASSWORD}
    )


def _refresh(world: SimpleNamespace, token: str | None = None) -> Any:
    if token is not None:
        world.client.cookies.clear()
        world.client.cookies.set(REFRESH_COOKIE, token)
    return world.client.post("/api/v1/auth/refresh")


def _sets_a_session(response: Any) -> bool:
    """Whether the answer sets the refresh cookie to a token (rather than clearing it)."""
    return any(
        c.startswith(f"{REFRESH_COOKIE}=") and "Max-Age=0" not in c
        for c in response.headers.get_list("set-cookie")
    )


def test_a_sign_in_without_the_store_sets_no_refresh_cookie(
    world: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    world.store.down = True
    with caplog.at_level("WARNING", logger="malspark.api.auth"):
        signed_in = _login(world)

    assert signed_in.status_code == 200 and signed_in.json()["access_token"]
    assert not _sets_a_session(signed_in)
    assert any("no refresh cookie" in r.getMessage() for r in caplog.records)

    # The store is back: the next refresh has no session to renew, and nothing
    # reads it as a replay.
    world.store.down = False
    assert _refresh(world).status_code == 401
    assert world.user.token_generation == 0
    assert "auth.refresh.reuse_detected" not in world.actions


def test_a_sign_in_without_the_store_leaves_no_earlier_session_behind(
    world: SimpleNamespace,
) -> None:
    """The cookie of an earlier sign-in, another account's perhaps, does not outlive this one."""
    _login(world)
    assert world.client.cookies.get(REFRESH_COOKIE)
    world.store.down = True
    _login(world)
    assert world.client.cookies.get(REFRESH_COOKIE) is None


def test_an_id_the_store_has_no_record_of_revokes_nothing(world: SimpleNamespace) -> None:
    token, _ = create_refresh_token(session_claims(world.user))

    refused = _refresh(world, token)

    assert refused.status_code == 401
    assert "Max-Age=0" in refused.headers["set-cookie"]
    assert world.user.token_generation == 0
    assert world.actions == ["auth.refresh.unknown"]


def test_a_store_that_came_back_empty_revokes_nothing(world: SimpleNamespace) -> None:
    assert _sets_a_session(_login(world))
    world.store.empty()
    world.actions.clear()

    assert _refresh(world).status_code == 401
    assert world.user.token_generation == 0
    assert world.actions == ["auth.refresh.unknown"]


def test_a_store_down_at_the_refresh_keeps_the_cookie(world: SimpleNamespace) -> None:
    _login(world)
    world.store.down = True
    refused = _refresh(world)
    assert refused.status_code == 401 and "set-cookie" not in refused.headers
    world.store.down = False
    assert _refresh(world).status_code == 200


def test_a_refresh_whose_successor_was_not_stored_drops_the_consumed_cookie(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kept, the consumed cookie would read as a replay once the grace window closed."""
    _login(world)

    async def _not_stored(_user_id: str, _jti: str) -> bool:
        return False

    monkeypatch.setattr(auth_module, "refresh_token_register", _not_stored)
    renewed = _refresh(world)

    assert renewed.status_code == 200 and renewed.json()["access_token"]
    assert not _sets_a_session(renewed)
    assert world.client.cookies.get(REFRESH_COOKIE) is None


def test_a_password_change_without_the_store_sets_no_refresh_cookie(
    world: SimpleNamespace,
) -> None:
    world.store.down = True
    changed = world.client.patch(
        "/api/v1/auth/me",
        json={"password": NEW_PASSWORD, "current_password": CURRENT_PASSWORD},
    )
    assert changed.status_code == 200 and changed.json()["access_token"]
    assert not _sets_a_session(changed)


def test_a_replay_long_after_the_grace_window_still_revokes(world: SimpleNamespace) -> None:
    _login(world)
    used = world.client.cookies.get(REFRESH_COOKIE)
    assert _refresh(world).status_code == 200

    async def _grace_over(r: Any) -> None:
        for key in await r.keys("auth:refresh:grace:*"):
            await r.delete(key)

    world.store.run(_grace_over)
    world.actions.clear()
    replayed = _refresh(world, used)

    assert replayed.json()["detail"] == "Refresh token has already been used"
    assert world.user.token_generation == 1
    assert world.actions == ["auth.refresh.reuse_detected", "auth.sessions.revoked"]


def test_a_session_ended_by_a_sign_out_is_a_consumed_one(world: SimpleNamespace) -> None:
    _login(world)
    ended = world.client.cookies.get(REFRESH_COOKIE)
    assert world.client.post("/api/v1/auth/logout").status_code == 204

    assert _refresh(world, ended).json()["detail"] == "Refresh token has already been used"
    assert world.user.token_generation == 1


@pytest.mark.parametrize("consume", ["rotate", "consume"])
def test_the_consumed_record_lives_as_long_as_the_token(
    world: SimpleNamespace, consume: str
) -> None:
    async def _use(r: Any) -> tuple[int, int]:
        assert await throttle.refresh_token_register("u1", "j1") is True
        await r.expire("auth:refresh:u1:j1", 1000)  # what is left of the token
        if consume == "rotate":
            assert await throttle.refresh_token_rotate("u1", "j1", "fp")
        else:
            assert await throttle.refresh_token_consume("u1", "j1")
        return (
            await r.exists("auth:refresh:u1:j1"),
            await r.ttl("auth:refresh:consumed:u1:j1"),
        )

    active, left = world.store.run(_use)
    assert active == 0
    assert 990 <= left <= 1000 < REFRESH_LIFETIME_S


def test_two_tabs_refreshing_at_once_keep_the_session(world: SimpleNamespace) -> None:
    _login(world)
    shared = world.client.cookies.get(REFRESH_COOKIE)
    first = _refresh(world)
    successor = world.client.cookies.get(REFRESH_COOKIE)
    second = _refresh(world, shared)

    assert first.status_code == 200
    assert second.status_code == 401 and "set-cookie" not in second.headers
    assert world.user.token_generation == 0
    assert _refresh(world, successor).status_code == 200
