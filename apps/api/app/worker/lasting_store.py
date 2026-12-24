"""Storing a finished result through a database outage and through a shutdown.

What an analysis or an enrichment found is paid for by the time it is stored,
so its store is not given up on because PostgreSQL restarts or because the
worker is told to stop while it runs. Both waits are bounded, and both say in
the log what they wait for.
"""

from __future__ import annotations

import asyncio
import errno
import functools
import socket
import time
from collections.abc import Awaitable, Callable, Coroutine
from contextlib import suppress
from typing import Any

from sqlalchemy.exc import DBAPIError, PendingRollbackError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app.logging_config import get_logger

logger = get_logger("worker.lasting_store")

# The pauses between attempts to store a result while the database cannot be
# reached, in seconds, the last one repeated. Each is shorter than the grace a
# shutdown gives a store.
STORE_RETRY_PAUSES: tuple[float, ...] = (1.0, 2.0, 5.0)
# How long after the first attempt a new one may still start: attempts and
# pauses together, on the clock.
STORE_WAIT_SECONDS = 300.0
# The longest one attempt waits for the database. The driver has no limit of
# its own, so a server that accepts and never answers would hold it for ever.
STORE_ATTEMPT_SECONDS = 60.0
# How long an attempt that was cut off may take to close its connection, each
# of the two times it is told to end (``_cut_off``).
CUT_OFF_GRACE = 1.0

# PostgreSQL's own words for a connection it ended or will not take yet: the
# connection-exception class, and the server stopping, crashing, starting up or
# full.
_LOST_SQLSTATE_CLASS = "08"
_LOST_SQLSTATES = frozenset({"57P01", "57P02", "57P03", "53300"})
# The network's: every other ``OSError`` is about this host (a full disk, a
# file it may not open), which waiting for the database does not mend.
_LOST_ERRNOS = frozenset(
    {
        errno.ECONNREFUSED,
        errno.ECONNRESET,
        errno.ECONNABORTED,
        errno.EPIPE,
        errno.ETIMEDOUT,
        errno.ENETUNREACH,
        errno.ENETDOWN,
        errno.EHOSTUNREACH,
        errno.EHOSTDOWN,
    }
)
# SQLAlchemy's code for a session whose connection was lost under it, as apart
# from one whose own statement was refused.
_LOST_UNDER_THE_SESSION = "8s2b"


def connection_lost(exc: BaseException) -> bool:
    """Whether ``exc`` says the database could not be reached, not that it refused a statement.

    An integrity error, a value refused, a statement the server would not run:
    none of them is this, and none of them passes by waiting.
    """
    if isinstance(exc, PendingRollbackError):
        return exc.code == _LOST_UNDER_THE_SESSION
    if isinstance(exc, PoolTimeoutError):
        return True
    if isinstance(exc, DBAPIError) and exc.connection_invalidated:
        return True
    if isinstance(exc, ConnectionError | TimeoutError | socket.gaierror):
        return True
    if isinstance(exc, OSError):
        # A connection tried on several addresses fails with one error that
        # carries no number and names no file.
        return exc.errno in _LOST_ERRNOS or (exc.errno is None and exc.filename is None)
    state = getattr(getattr(exc, "orig", None) or exc, "sqlstate", None)
    return isinstance(state, str) and (
        state.startswith(_LOST_SQLSTATE_CLASS) or state in _LOST_SQLSTATES
    )


# Attempts that did not end when they were cut off, held so that none is
# collected while it still closes its connection.
_LEFT: set[asyncio.Task[Any]] = set()


async def in_time[T](unit: Coroutine[Any, Any, T], seconds: float | None = None) -> T:
    """``unit``'s result, or ``TimeoutError`` after ``seconds`` (``STORE_ATTEMPT_SECONDS``).

    ``unit`` runs in a task of its own: closing the session of a statement that
    was cut off can wait on the same silent server, so the caller goes on
    whether or not that close returns.
    """
    limit = STORE_ATTEMPT_SECONDS if seconds is None else seconds
    task = asyncio.create_task(unit)
    try:
        await asyncio.wait({task}, timeout=limit)
        if task.done():
            return task.result()
        raise TimeoutError(f"no answer within {limit:.0f} s")
    finally:
        if not task.done():
            await _cut_off(task)


async def _cut_off(task: asyncio.Task[Any]) -> None:
    """End ``task`` and wait at most twice ``CUT_OFF_GRACE`` for it.

    The first cancellation ends the statement, and the driver then closes the
    connection by asking the server; the second ends our wait for that. The
    driver's own close may stay behind with its socket until the server answers
    or the network gives the connection up.
    """
    _LEFT.add(task)
    task.add_done_callback(_LEFT.discard)
    task.add_done_callback(lambda ended: ended.cancelled() or ended.exception())
    for _ in range(2):
        task.cancel()
        await asyncio.wait({task}, timeout=CUT_OFF_GRACE)
        if task.done():
            return
    logger.warning(
        "A database call that was cut off has not closed its connection; it is left behind.",
        extra={"component": "store"},
    )


def held_in_time[**P, T](
    ask: Callable[P, Coroutine[Any, Any, T]],
) -> Callable[P, Coroutine[Any, Any, T | None]]:
    """Hold each call of a database helper to :func:`in_time`; past it, log and answer ``None``."""

    @functools.wraps(ask)
    async def _held(*args: P.args, **kwargs: P.kwargs) -> T | None:
        try:
            return await in_time(ask(*args, **kwargs))
        except TimeoutError as exc:
            logger.error(
                "The database gave %s %s; it was given up on.",
                ask.__name__,
                exc,
                extra={"component": "store"},
            )
            return None

    return _held


class StoreWait:
    """How long the stores of one result wait for the database: one budget, on the clock.

    It starts with the first attempt and is shared by every store it is handed
    to. ``hurry`` is called when the worker shuts down: a pause in progress ends
    at once and the later ones are as short as the first, so the store uses the
    grace it is given.
    """

    def __init__(self, seconds: float | None = None) -> None:
        self._seconds = STORE_WAIT_SECONDS if seconds is None else seconds
        self._ends: float | None = None
        self._paused = 0
        self._hurried = asyncio.Event()

    def begin(self) -> None:
        if self._ends is None:
            self._ends = time.monotonic() + self._seconds

    def hurry(self) -> None:
        self._hurried.set()

    def next_pause(self) -> float | None:
        """The pause before the next attempt, ``None`` when none may start any more."""
        self.begin()
        assert self._ends is not None
        pause = STORE_RETRY_PAUSES[min(self._paused, len(STORE_RETRY_PAUSES) - 1)]
        if self._hurried.is_set():
            pause = min(pause, STORE_RETRY_PAUSES[0])
        if time.monotonic() + pause >= self._ends:
            return None
        self._paused += 1
        return pause

    async def sleep(self, pause: float) -> None:
        if self._hurried.is_set():
            await asyncio.sleep(pause)
            return
        with suppress(TimeoutError):
            await asyncio.wait_for(self._hurried.wait(), timeout=pause)


async def store_through_an_outage[T](
    store: Callable[[], Coroutine[Any, Any, T]],
    landed: Callable[[], Coroutine[Any, Any, T | None]],
    *,
    what: str,
    waiting: StoreWait,
    job_id: str = "",
) -> T:
    """``store()``, tried again after a pause while the database cannot be reached.

    ``store`` opens a session of its own each time and commits it. Only a lost
    connection is waited for (:func:`connection_lost`), an attempt that had no
    answer in ``STORE_ATTEMPT_SECONDS`` among them; any other failure is
    raised at once. A connection can be lost after the commit reached the
    server and before its answer came back, so ``landed`` is asked before
    anything is written again: it answers what the lost attempt stored, or
    ``None`` when nothing of it is there, and raises when it cannot read. It is
    asked too when a later attempt is refused for another reason, since what
    refuses it can be the earlier attempt's own rows.

    Once ``waiting`` allows no further attempt the last failure is raised. A
    store that starts after that still gets its one attempt.
    """
    waiting.begin()
    lost = False
    while True:
        try:
            if lost:
                found = await in_time(landed())
                if found is not None:
                    logger.warning(
                        "%s had been stored: only the database's answer was lost.",
                        what,
                        extra={"job_id": job_id, "component": "store"},
                    )
                    return found
            return await in_time(store())
        except Exception as exc:
            if not connection_lost(exc):
                if lost:
                    found = await in_time(landed())
                    if found is not None:
                        return found
                raise
            pause = waiting.next_pause()
            if pause is None:
                raise
            lost = True
            logger.warning(
                "%s waits for the database (%s); trying again in %.0f s.",
                what,
                type(exc).__name__,
                pause,
                extra={"job_id": job_id, "component": "store"},
            )
        await waiting.sleep(pause)


async def through_a_shutdown[T](
    unit: Coroutine[Any, Any, T],
    *,
    grace: float,
    what: str | Callable[[], str],
    job_id: str = "",
    waiting: StoreWait | None = None,
    abandoned: Callable[[], Awaitable[None]] | None = None,
    abandon_grace: float = 0.0,
) -> T:
    """``unit``'s result, a shutdown that arrives meanwhile waiting ``grace`` seconds for it.

    A worker shutting down cancels the task that is running the job. ``unit``
    runs in a task of its own that the cancellation does not reach, and is
    waited for at most ``grace``; ending in time, its result is returned and
    the job ends as the finished job it is. Past the grace it is cancelled,
    ``abandoned`` is run and the cancellation carries on, the two together held
    to ``abandon_grace``. A second cancellation ends the wait at once.
    ``waiting`` is what ``unit`` waits for the database with, told of the
    shutdown; ``what`` may be a callable that names what ``unit`` is doing now.
    """

    def _what() -> str:
        return what if isinstance(what, str) else what()

    task = asyncio.create_task(unit)
    current = asyncio.current_task()
    try:
        if current is None or not current.cancelling():
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                if current is None or not current.cancelling():
                    raise  # the unit's own, not a shutdown's
        if waiting is not None:
            waiting.hurry()
        if not task.done():
            logger.warning(
                "The worker is shutting down; %s is given %.0f s to finish.",
                _what(),
                grace,
                extra={"job_id": job_id, "component": "store"},
            )
            await asyncio.wait({task}, timeout=grace)
        if task.done():
            return task.result()
        logger.error(
            "%s did not finish within %.0f s of the shutdown and was abandoned.",
            _what(),
            grace,
            extra={"job_id": job_id, "component": "store"},
        )
        task.cancel()
        try:
            async with asyncio.timeout(abandon_grace):
                await asyncio.wait({task})
                if abandoned is not None:
                    await abandoned()
        except TimeoutError:
            logger.warning(
                "How %s ended was not recorded before the shutdown went on.",
                _what(),
                extra={"job_id": job_id, "component": "store"},
            )
        raise asyncio.CancelledError
    finally:
        if not task.done():
            task.cancel()
