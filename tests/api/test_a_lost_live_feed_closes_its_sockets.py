"""A subscription Redis drops ends the job's sockets, so each client dials again.

Left open they would carry heartbeats and no event. The console redials on any
close that refused nothing, with the cursor of the last event it holds.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from app.api import ws as ws_module

JOB = "11111111-1111-4111-8111-111111111111"


class _Socket:
    def __init__(self) -> None:
        self.scope: dict[str, Any] = {}
        self.sent: list[str] = []
        self.closed: list[int] = []

    async def accept(self, subprotocol: str | None = None) -> None:
        return None

    async def send_text(self, text: str) -> None:
        self.sent.append(text)

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        self.closed.append(code)


class _PubSub:
    """One event, then the connection is lost: every later call raises."""

    def __init__(self, redis: _Redis) -> None:
        self.redis = redis

    async def subscribe(self, channel: str) -> None:
        self.redis.subscriptions += 1

    async def get_message(self, **_kwargs: Any) -> dict[str, Any]:
        if self.redis.events:
            return {"type": "message", "data": self.redis.events.pop(0)}
        raise ConnectionError("connection lost")

    async def unsubscribe(self, *_channels: str) -> None:
        raise ConnectionError("connection lost")

    async def aclose(self) -> None:
        raise ConnectionError("connection lost")


class _Redis:
    def __init__(self) -> None:
        self.events = [b'{"event": "one"}']
        self.subscriptions = 0
        self.closed = 0

    def pubsub(self) -> _PubSub:
        return _PubSub(self)

    async def aclose(self) -> None:
        self.closed += 1


@pytest.mark.asyncio
async def test_a_lost_subscription_closes_every_socket_of_the_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redis = _Redis()
    monkeypatch.setattr(ws_module.aioredis, "from_url", lambda *_a, **_k: redis)
    manager = ws_module.ConnectionManager()
    first, second = _Socket(), _Socket()
    await manager.connect(first, JOB)  # type: ignore[arg-type]
    await manager.connect(second, JOB)  # type: ignore[arg-type]

    await asyncio.wait(list(manager._tasks.values()), timeout=5)

    assert first.closed == second.closed == [1013]
    assert first.sent and second.sent
    # The Redis connection is released although its subscription no longer answers.
    assert redis.closed == 1

    # A client that dials again gets a listener of its own.
    redis.events = [b'{"event": "two"}']
    again = _Socket()
    await manager.connect(again, JOB)  # type: ignore[arg-type]
    await asyncio.wait(list(manager._tasks.values()), timeout=5)
    assert redis.subscriptions == 2
    assert again.sent


@pytest.mark.asyncio
async def test_the_last_client_leaving_closes_nothing_with_the_lost_feed_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redis = _Redis()

    async def _waits(self: _PubSub, **_kwargs: Any) -> None:
        await asyncio.sleep(30)

    monkeypatch.setattr(_PubSub, "get_message", _waits)
    monkeypatch.setattr(ws_module.aioredis, "from_url", lambda *_a, **_k: redis)
    manager = ws_module.ConnectionManager()
    socket = _Socket()
    await manager.connect(socket, JOB)  # type: ignore[arg-type]
    listener = manager._tasks[JOB]
    await asyncio.sleep(0)
    await manager.disconnect(socket, JOB)  # type: ignore[arg-type]
    await asyncio.wait([listener], timeout=5)
    assert socket.closed == []
