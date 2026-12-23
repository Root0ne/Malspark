"""What counts as a database out of reach, how it is waited for, and how a shutdown waits.

``app.worker.lasting_store``: only a lost connection is waited for, what a lost
attempt stored is looked for before anything is written again, and a shutdown
waits for a store within its grace and no longer.
"""

from __future__ import annotations

import asyncio
import errno
from typing import Any

import pytest
from sqlalchemy.exc import (
    DBAPIError,
    IntegrityError,
    OperationalError,
    PendingRollbackError,
    ProgrammingError,
)
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app.worker.lasting_store import (
    STORE_RETRY_PAUSES,
    connection_lost,
    store_through_an_outage,
    through_a_shutdown,
)


class _Answered(Exception):
    """A driver's error with PostgreSQL's code on it."""

    def __init__(self, sqlstate: str) -> None:
        self.sqlstate = sqlstate


def _invalidated() -> DBAPIError:
    return DBAPIError("SELECT", {}, Exception("gone"), connection_invalidated=True)


@pytest.mark.parametrize(
    "exc",
    [
        ConnectionRefusedError("x"),
        ConnectionResetError("x"),
        TimeoutError(),
        OSError(errno.EHOSTUNREACH, "no route"),
        OSError("Multiple exceptions: [Errno 111] …, [Errno 111] …"),
        PoolTimeoutError(),
        OperationalError("SELECT", {}, _Answered("57P01")),
        OperationalError("SELECT", {}, _Answered("57P03")),
        DBAPIError("SELECT", {}, _Answered("08006")),
        _invalidated(),
        PendingRollbackError("x", code="8s2b"),
    ],
)
def test_a_database_out_of_reach_is_waited_for(exc: Exception) -> None:
    assert connection_lost(exc)


@pytest.mark.parametrize(
    "exc",
    [
        IntegrityError("INSERT", {}, _Answered("23505")),
        ProgrammingError("SELECT", {}, _Answered("42P01")),
        DBAPIError("INSERT", {}, _Answered("22P05")),
        PendingRollbackError("x", code="7s2a"),
        OSError(errno.ENOSPC, "disk full"),
        FileNotFoundError(errno.ENOENT, "gone", "name"),
        ValueError("x"),
    ],
)
def test_a_refusal_is_not(exc: Exception) -> None:
    assert not connection_lost(exc)


def test_the_pauses_grow_and_add_up_to_about_five_minutes() -> None:
    assert list(STORE_RETRY_PAUSES) == sorted(STORE_RETRY_PAUSES)
    assert 270 <= sum(STORE_RETRY_PAUSES) <= 330


class _Attempts:
    """A store that fails with each of ``failures`` in turn, and what it is asked."""

    def __init__(self, *failures: Exception, landed: Any = None) -> None:
        self.failures = list(failures)
        self.found = landed
        self.asked: list[str] = []

    async def store(self) -> str:
        self.asked.append("store")
        if self.failures:
            raise self.failures.pop(0)
        return "stored"

    async def landed(self) -> Any:
        self.asked.append("landed")
        if isinstance(self.found, Exception):
            raise self.found
        return self.found


async def _through(attempts: _Attempts, *pauses: float) -> str:
    return await store_through_an_outage(
        attempts.store, attempts.landed, what="It", pauses=iter(pauses)
    )


@pytest.mark.asyncio
async def test_a_lost_attempt_is_looked_for_before_the_next() -> None:
    attempts = _Attempts(ConnectionError(), ConnectionError())
    assert await _through(attempts, 0, 0) == "stored"
    assert attempts.asked == ["store", "landed", "store", "landed", "store"]


@pytest.mark.asyncio
async def test_one_that_landed_is_the_result() -> None:
    attempts = _Attempts(ConnectionError(), landed="there")
    assert await _through(attempts, 0) == "there"
    assert attempts.asked == ["store", "landed"]


@pytest.mark.asyncio
async def test_a_refusal_after_a_lost_attempt_is_checked_against_it() -> None:
    """The lost attempt's own rows refuse the next one: it landed after it was looked for."""
    attempts = _Attempts(ConnectionError(), IntegrityError("INSERT", {}, Exception()))
    answers = iter([None, "there"])

    async def _landed() -> Any:
        return next(answers)

    attempts.landed = _landed  # type: ignore[method-assign]
    assert await _through(attempts, 0) == "there"


@pytest.mark.asyncio
async def test_a_look_that_cannot_be_made_waits_like_a_store() -> None:
    attempts = _Attempts(ConnectionError(), landed=ConnectionError())
    with pytest.raises(ConnectionError):
        await _through(attempts, 0, 0, 0)
    assert attempts.asked == ["store", "landed", "landed", "landed"], "nothing written unseen"


@pytest.mark.asyncio
async def test_a_refusal_is_raised_at_once() -> None:
    attempts = _Attempts(IntegrityError("INSERT", {}, Exception()))
    with pytest.raises(IntegrityError):
        await _through(attempts, 0, 0)
    assert attempts.asked == ["store"]


@pytest.mark.asyncio
async def test_a_unit_that_fails_raises_as_itself() -> None:
    async def _fails() -> None:
        raise KeyError("x")

    with pytest.raises(KeyError):
        await through_a_shutdown(_fails(), grace=1, what="It")


async def _stopped(unit: Any, **kwargs: Any) -> asyncio.Task[Any]:
    task = asyncio.create_task(through_a_shutdown(unit, what="It", **kwargs))
    await asyncio.sleep(0.01)
    task.cancel()
    await asyncio.wait({task}, timeout=10)
    return task


@pytest.mark.asyncio
async def test_a_unit_that_ends_within_the_grace_is_returned() -> None:
    task = await _stopped(asyncio.sleep(0.05, "done"), grace=5)
    assert task.result() == "done"


@pytest.mark.asyncio
async def test_one_that_does_not_is_ended_before_what_follows_it() -> None:
    order: list[str] = []

    async def _unit() -> None:
        try:
            await asyncio.sleep(3600)
        finally:
            order.append("ended")

    async def _abandoned() -> None:
        order.append("abandoned")

    task = await _stopped(_unit(), grace=0.02, abandoned=_abandoned, abandon_grace=5)
    assert task.cancelled()
    assert order == ["ended", "abandoned"]


@pytest.mark.asyncio
async def test_recording_it_is_bounded_too() -> None:
    task = await _stopped(
        asyncio.sleep(3600),
        grace=0.01,
        abandoned=lambda: asyncio.sleep(3600),
        abandon_grace=0.02,
    )
    assert task.cancelled()


@pytest.mark.asyncio
async def test_a_stop_that_came_first_still_leaves_the_grace() -> None:
    """The cancellation was already delivered elsewhere in the task before the unit started."""

    async def _job() -> str:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            pass
        return await through_a_shutdown(asyncio.sleep(0.02, "done"), grace=5, what="It")

    task = asyncio.create_task(_job())
    await asyncio.sleep(0.01)
    task.cancel()
    assert await task == "done"
