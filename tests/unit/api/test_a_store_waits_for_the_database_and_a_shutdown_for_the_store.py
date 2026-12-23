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

from app.worker import lasting_store
from app.worker.lasting_store import (
    STORE_RETRY_PAUSES,
    StoreWait,
    connection_lost,
    in_time,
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


def test_no_pause_outlasts_the_grace_a_shutdown_gives_the_store() -> None:
    from app.worker.analysis_worker import STOP_KEEP_GRACE
    from app.worker.enrich_worker import ENRICH_STORE_GRACE

    assert list(STORE_RETRY_PAUSES) == sorted(STORE_RETRY_PAUSES)
    assert STORE_RETRY_PAUSES[-1] < min(STOP_KEEP_GRACE, ENRICH_STORE_GRACE)


def test_the_five_minutes_are_counted_on_the_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Attempts take from the same five minutes the pauses do, and the last pause repeats."""
    now = [0.0]
    monkeypatch.setattr(lasting_store.time, "monotonic", lambda: now[0])
    waiting = StoreWait()
    waiting.begin()
    pauses = []
    while (pause := waiting.next_pause()) is not None:
        pauses.append(pause)
        now[0] += pause + 60  # an attempt that was cut off
    assert pauses == [1.0, 2.0, 5.0, 5.0, 5.0]
    assert now[0] >= 300 - STORE_RETRY_PAUSES[-1]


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


async def _through(attempts: _Attempts, waiting: StoreWait | None = None) -> str:
    return await store_through_an_outage(
        attempts.store, attempts.landed, what="It", waiting=waiting or StoreWait()
    )


@pytest.fixture(autouse=True)
def _no_real_pauses(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if "the_five_minutes" not in request.node.name and "no_pause" not in request.node.name:
        monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (0.0,))


@pytest.mark.asyncio
async def test_a_lost_attempt_is_looked_for_before_the_next() -> None:
    attempts = _Attempts(ConnectionError(), ConnectionError())
    assert await _through(attempts) == "stored"
    assert attempts.asked == ["store", "landed", "store", "landed", "store"]


@pytest.mark.asyncio
async def test_one_that_landed_is_the_result() -> None:
    attempts = _Attempts(ConnectionError(), landed="there")
    assert await _through(attempts) == "there"
    assert attempts.asked == ["store", "landed"]


@pytest.mark.asyncio
async def test_a_refusal_after_a_lost_attempt_is_checked_against_it() -> None:
    """The lost attempt's own rows refuse the next one: it landed after it was looked for."""
    attempts = _Attempts(ConnectionError(), IntegrityError("INSERT", {}, Exception()))
    answers = iter([None, "there"])

    async def _landed() -> Any:
        return next(answers)

    attempts.landed = _landed  # type: ignore[method-assign]
    assert await _through(attempts) == "there"


@pytest.mark.asyncio
async def test_a_look_that_cannot_be_made_waits_like_a_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (0.01,))
    attempts = _Attempts(ConnectionError(), landed=ConnectionError())
    with pytest.raises(ConnectionError):
        await _through(attempts, StoreWait(0.5))
    assert attempts.asked[:3] == ["store", "landed", "landed"]
    assert "store" not in attempts.asked[1:], "nothing written unseen"


@pytest.mark.asyncio
async def test_a_budget_that_is_spent_leaves_the_next_store_one_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (0.01,))
    waiting = StoreWait(0.05)
    with pytest.raises(ConnectionError):
        await _through(_Attempts(*[ConnectionError() for _ in range(99)]), waiting)
    second = _Attempts(ConnectionError(), ConnectionError())
    with pytest.raises(ConnectionError):
        await _through(second, waiting)
    assert second.asked == ["store"]


@pytest.mark.asyncio
async def test_an_attempt_that_gets_no_answer_is_cut_off_and_looked_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_ATTEMPT_SECONDS", 0.05)
    attempts = _Attempts()
    answer = attempts.store

    async def _silent_once() -> str:
        if not attempts.asked:
            attempts.asked.append("silent")
            await asyncio.sleep(3600)
        return await answer()

    attempts.store = _silent_once  # type: ignore[method-assign]
    assert await asyncio.wait_for(_through(attempts), 10) == "stored"
    assert attempts.asked == ["silent", "landed", "store"]


@pytest.mark.asyncio
async def test_an_attempt_whose_close_hangs_too_is_told_twice_and_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The driver closes a cut-off connection by asking the server that does not answer."""
    monkeypatch.setattr(lasting_store, "CUT_OFF_GRACE", 0.02)
    release = asyncio.Event()
    told: list[str] = []

    async def _hangs() -> None:
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                told.append("end")

    with pytest.raises(TimeoutError):
        await asyncio.wait_for(in_time(_hangs(), 0.02), 10)
    assert told == ["end", "end"]
    release.set()


@pytest.mark.asyncio
async def test_a_shutdown_ends_a_pause_and_the_store_is_tried_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lasting_store, "STORE_RETRY_PAUSES", (30.0,))
    attempts = _Attempts(ConnectionError())
    waiting = StoreWait()
    task = await _stopped(_through(attempts, waiting), grace=1, waiting=waiting)
    assert task.result() == "stored"


@pytest.mark.asyncio
async def test_the_log_names_what_was_cut_short(caplog: pytest.LogCaptureFixture) -> None:
    doing = ["the store"]

    async def _unit() -> None:
        doing[0] = "the memory write"
        await asyncio.sleep(3600)

    task = asyncio.create_task(through_a_shutdown(_unit(), grace=0.01, what=lambda: doing[0]))
    await asyncio.sleep(0.01)
    task.cancel()
    await asyncio.wait({task}, timeout=10)
    assert any(r.getMessage().startswith("the memory write did not finish") for r in caplog.records)


@pytest.mark.asyncio
async def test_a_refusal_is_raised_at_once() -> None:
    attempts = _Attempts(IntegrityError("INSERT", {}, Exception()))
    with pytest.raises(IntegrityError):
        await _through(attempts)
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
