"""Storing a finished result through a database outage and through a shutdown.

What an analysis or an enrichment found is paid for by the time it is stored,
so its store is not given up on because PostgreSQL restarts or because the
worker is told to stop while it runs. Both waits are bounded, and both say in
the log what they wait for.
"""

from __future__ import annotations

import asyncio
import errno
import socket
from collections.abc import Awaitable, Callable, Coroutine, Iterator
from typing import Any

from sqlalchemy.exc import DBAPIError, PendingRollbackError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app.logging_config import get_logger

logger = get_logger("worker.lasting_store")

# The pauses between attempts to store a result while the database cannot be
# reached, in seconds: short ones for a restart, then a minute at a time, about
# five minutes in all.
STORE_RETRY_PAUSES: tuple[float, ...] = (1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 60.0, 60.0, 60.0)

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


async def store_through_an_outage[T](
    store: Callable[[], Awaitable[T]],
    landed: Callable[[], Awaitable[T | None]],
    *,
    what: str,
    pauses: Iterator[float],
    job_id: str = "",
) -> T:
    """``store()``, tried again after each pause while the database cannot be reached.

    ``store`` opens a session of its own each time and commits it. Only a lost
    connection is waited for (:func:`connection_lost`); any other failure is
    raised at once. A connection can be lost after the commit reached the
    server and before its answer came back, so ``landed`` is asked before
    anything is written again: it answers what the lost attempt stored, or
    ``None`` when nothing of it is there, and raises when it cannot read. It is
    asked too when a later attempt is refused for another reason, since what
    refuses it can be the earlier attempt's own rows.

    ``pauses`` is consumed as it is used, so the stores of one run that share
    it share one budget. Once it is empty the last failure is raised.
    """
    lost = False
    while True:
        try:
            if lost:
                found = await landed()
                if found is not None:
                    logger.warning(
                        "%s had been stored: only the database's answer was lost.",
                        what,
                        extra={"job_id": job_id, "component": "store"},
                    )
                    return found
            return await store()
        except Exception as exc:
            if not connection_lost(exc):
                if lost:
                    found = await landed()
                    if found is not None:
                        return found
                raise
            pause = next(pauses, None)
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
        await asyncio.sleep(pause)


async def through_a_shutdown[T](
    unit: Coroutine[Any, Any, T],
    *,
    grace: float,
    what: str,
    job_id: str = "",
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
    """
    task = asyncio.create_task(unit)
    current = asyncio.current_task()
    try:
        if current is None or not current.cancelling():
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                if current is None or not current.cancelling():
                    raise  # the unit's own, not a shutdown's
        if not task.done():
            logger.warning(
                "The worker is shutting down; %s is given %.0f s to finish.",
                what,
                grace,
                extra={"job_id": job_id, "component": "store"},
            )
            await asyncio.wait({task}, timeout=grace)
        if task.done():
            return task.result()
        logger.error(
            "%s did not finish within %.0f s of the shutdown and was abandoned.",
            what,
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
                what,
                extra={"job_id": job_id, "component": "store"},
            )
        raise asyncio.CancelledError
    finally:
        if not task.done():
            task.cancel()
