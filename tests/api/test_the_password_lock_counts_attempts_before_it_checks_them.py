"""The password lock counts one client's attempts on one account, before each is checked.

* Attempts sent at once cannot all pass a count none of them is in yet.
* A client is one however it writes its address: an IPv6 client by its /64. A
  password confirmation is counted per account, whatever address it comes from.
* A stranger's failed sign-ins lock neither the account's owner, who signs in
  from another address, nor the owner's own password confirmations.
* With Redis down nobody is locked out, and each uncounted attempt is logged.
* No database connection is held while a password waits for a thread or is hashed.
* The check runs off the event loop, and an account that does not exist costs
  the same check as one that does.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import fakeredis
import httpx
import pytest
from fastapi import FastAPI, HTTPException

from app.api.v1 import auth as auth_module
from app.auth import password as password_module
from app.auth import step_up, throttle
from app.auth.password import hash_password
from app.database import get_db
from app.runtime_config import API_DEFAULTS
from tests.credential_shapes import password

RIGHT = password(variant=2)
WRONG = password()
OWNER, STRANGER = "198.51.100.1", "203.0.113.9"
MAXIMUM = API_DEFAULTS["login_max_attempts"]


class _FakeRuntimeConfig:
    async def get(self, name: str) -> Any:
        return API_DEFAULTS[name]


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    user = SimpleNamespace(
        id=uuid.uuid4(),
        email="analyst@example.com",
        role="analyst",
        is_active=True,
        hashed_password=hash_password(RIGHT),
        token_generation=0,
    )
    server = fakeredis.FakeServer()
    state = SimpleNamespace(user=user, known=True, down=False)

    async def _redis() -> Any | None:
        if state.down:
            return None
        return fakeredis.FakeAsyncRedis(server=server, decode_responses=True)

    async def _address(request: Any) -> str:
        return request.headers["x-test-address"]

    monkeypatch.setattr(throttle, "_redis", _redis)
    for module in (throttle, auth_module):
        monkeypatch.setattr(module, "runtime_config", _FakeRuntimeConfig())
    monkeypatch.setattr(auth_module, "request_client_ip", _address)
    monkeypatch.setattr(auth_module.audit, "record", AsyncMock())

    def _row() -> MagicMock:
        row = MagicMock()
        row.scalar_one_or_none.return_value = user if state.known else None
        return row

    db = MagicMock(execute=AsyncMock(side_effect=lambda *_a, **_k: _row()), commit=AsyncMock())
    app = FastAPI()
    app.include_router(auth_module.router, prefix="/api/v1")
    app.dependency_overrides[get_db] = lambda: db
    state.app, state.db = app, db
    return state


def _client(world: SimpleNamespace) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=world.app), base_url="https://testserver"
    )


async def _login(client: httpx.AsyncClient, secret: str, address: str) -> int:
    answer = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": secret},
        headers={"x-test-address": address},
    )
    return answer.status_code


@pytest.mark.asyncio
async def test_attempts_sent_at_once_are_held_to_the_maximum(world: SimpleNamespace) -> None:
    async with _client(world) as client:
        answers = await asyncio.gather(
            *(_login(client, WRONG, STRANGER) for _ in range(MAXIMUM + 5))
        )
        assert sorted(answers) == [401] * MAXIMUM + [429] * 5
        # Locked is locked: the right password from there is refused too.
        assert await _login(client, RIGHT, STRANGER) == 429


@pytest.mark.parametrize(
    ("written", "keyed"),
    [
        ("198.51.100.1", "198.51.100.1"),
        ("198.51.100.1:52814", "198.51.100.1"),
        ("::ffff:198.51.100.1", "198.51.100.1"),
        ("[::ffff:198.51.100.1]:443", "198.51.100.1"),
        ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
        ("2001:DB8:1:2:bbbb::9", "2001:db8:1:2::/64"),
        ("[2001:db8:1:2::9]:443", "2001:db8:1:2::/64"),
        ("[2001:db8:1:2::9]", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:3:4:5:6:52814", "2001:db8:1:2::/64"),
        ("2001:db8:1:2::9:52814", "2001:db8:1:2::/64"),
        ("::ffff:198.51.100.1:52814", "198.51.100.1"),
        ("64:ff9b::198.51.100.1", "198.51.100.1"),
        ("64:ff9b::c633:6401", "198.51.100.1"),
        ("fe80::1%eth0", "fe80::/64"),
        ("unknown", "unknown"),
        ("proxy:443", "proxy:443"),
        ("1:2:3:4:5:6:7:8:9:10", "1:2:3:4:5:6:7:8:9:10"),
        ("", ""),
    ],
)
def test_a_client_s_address_is_keyed_by_the_part_that_stays(written: str, keyed: str) -> None:
    from app.auth.address import coarse_address

    assert coarse_address(written) == keyed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "written",
    ["2001:db8:1:2:{n:x}::{n:x}", "198.51.100.1:{n}"],
    ids=["another-address-of-its-64", "another-port"],
)
async def test_a_client_that_changes_what_it_can_change_is_one_client(
    world: SimpleNamespace, written: str
) -> None:
    async with _client(world) as client:
        answers = [
            await _login(client, WRONG, written.format(n=1000 + n)) for n in range(MAXIMUM + 1)
        ]
        assert answers == [401] * MAXIMUM + [429]
        assert await _login(client, RIGHT, "2001:db8:1:3::1") == 200


@pytest.mark.asyncio
async def test_a_stranger_locks_neither_the_owner_s_sign_in_nor_a_confirmation(
    world: SimpleNamespace,
) -> None:
    async with _client(world) as client:
        for _ in range(MAXIMUM + 1):
            last = await _login(client, WRONG, STRANGER)
        assert last == 429
        assert await _login(client, RIGHT, OWNER) == 200
    # Behind one shared address too, a confirmation has its own count.
    request = SimpleNamespace(headers={"x-test-address": STRANGER})
    await step_up.check_current_password(
        world.user, RIGHT, db=world.db, request=request, action="t"
    )


@pytest.mark.asyncio
async def test_the_right_password_starts_the_count_again(world: SimpleNamespace) -> None:
    async with _client(world) as client:
        for _ in range(2):
            for _ in range(MAXIMUM - 1):
                assert await _login(client, WRONG, OWNER) == 401
            assert await _login(client, RIGHT, OWNER) == 200


@pytest.mark.asyncio
async def test_confirmations_are_locked_by_their_own_count(world: SimpleNamespace) -> None:
    addresses = iter(range(1, 255))

    async def _confirm(secret: str) -> int:
        # From another address each time: the session is one account's wherever it is used.
        address = f"203.0.113.{next(addresses)}"
        request = SimpleNamespace(
            headers={"x-test-address": address}, client=SimpleNamespace(host=address)
        )
        try:
            await step_up.check_current_password(
                world.user, secret, db=world.db, request=request, action="t"
            )
        except step_up.HTTPException as exc:
            return exc.status_code
        return 200

    assert [await _confirm(WRONG) for _ in range(MAXIMUM)] == [400] * MAXIMUM
    assert await _confirm(RIGHT) == 429
    async with _client(world) as client:
        assert await _login(client, RIGHT, OWNER) == 200


@pytest.mark.asyncio
async def test_without_the_store_nobody_is_locked_out_and_each_attempt_is_logged(
    world: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    world.down = True
    with caplog.at_level("WARNING", logger="malspark.auth.throttle"):
        async with _client(world) as client:
            for _ in range(MAXIMUM + 1):
                assert await _login(client, WRONG, OWNER) == 401
            assert await _login(client, RIGHT, OWNER) == 200
    assert sum("not counted" in r.getMessage() for r in caplog.records) == MAXIMUM + 2


@pytest.mark.asyncio
@pytest.mark.parametrize("known", [True, False])
async def test_the_check_runs_off_the_loop_and_for_an_unknown_account_too(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, known: bool
) -> None:
    world.known = known
    threads: list[str] = []
    real = password_module._ph.verify

    class _Recorded:
        def verify(self, *args: Any) -> bool:
            threads.append(threading.current_thread().name)
            return real(*args)

    password_module._nobodys_hash()  # made once per process, before the hasher is replaced
    monkeypatch.setattr(password_module, "_ph", _Recorded())
    async with _client(world) as client:
        assert await _login(client, WRONG, OWNER) == 401
    assert len(threads) == 1
    assert threads[0].startswith("password-hash")


@pytest.mark.asyncio
@pytest.mark.parametrize("asked", ["register", "login", "confirm"])
async def test_the_connection_is_given_back_before_a_password_is_worked_on(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, asked: str
) -> None:
    given_back: list[int] = []
    real = password_module._ph

    class _Recorded:
        def verify(self, *args: Any) -> bool:
            given_back.append(world.db.commit.await_count)
            return real.verify(*args)

        def hash(self, *args: Any) -> str:
            given_back.append(world.db.commit.await_count)
            return real.hash(*args)

    password_module._nobodys_hash()  # made once per process, before the hasher is replaced
    monkeypatch.setattr(password_module, "_ph", _Recorded())
    async with _client(world) as client:
        if asked == "login":
            assert await _login(client, RIGHT, OWNER) == 200
        elif asked == "register":
            world.known = False
            # As far as the first write, which is past the hash.
            world.db.flush = AsyncMock(side_effect=HTTPException(409, "taken"))
            answer = await client.post(
                "/api/v1/auth/register",
                json={"email": "new@example.com", "password": RIGHT, "full_name": "New"},
            )
            assert answer.status_code == 409 and world.db.flush.await_count == 1
        else:
            await step_up.check_current_password(
                world.user, RIGHT, db=world.db, request=SimpleNamespace(headers={}), action="t"
            )
    assert given_back == [1]
