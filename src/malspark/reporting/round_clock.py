"""The clock of a report round, read by the correction made inside it.

A section, and the narrative where a wait is configured, is one wait around its
first answer and that answer's correction. The wait ends by cancelling all of
it, the paid first answer included. A correction is therefore held to what the
clock has left, less a margin: it ends first, as a request that ran out of time
does, and the answer before it stands (``llm.transient.answer_lost``). A
cancellation from outside still ends the round.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextvars import ContextVar
from typing import Any

from malspark.core.context_reset import reset_in_own_context
from malspark.llm.fallback import MIN_TURN_DEADLINE_SECONDS
from malspark.llm.transient import NoTimeLeft, answered_by

# How long before the round's own end its correction ends, in seconds: time to
# close the request and to check the answer that stands. A tenth of a short wait.
MARGIN_SECONDS = 2.0


class RoundClock:
    """One round's wait: ``wait[0]`` seconds from now, longer where ``longer`` says so.

    ``longer`` sizes the wait again, asked when it is about to run out; the
    wait is never shortened, and ``extended`` is called with the seconds left
    where it grew. ``wait`` is the caller's own list, so it reads the wait that
    applied.
    """

    def __init__(
        self,
        wait: list[float],
        *,
        longer: Callable[[], float] | None = None,
        extended: Callable[[float], None] | None = None,
    ) -> None:
        self.wait = wait
        self._longer = longer
        self._extended = extended
        self._began = asyncio.get_running_loop().time()

    def left(self) -> float:
        """The seconds left, below zero once the wait is over."""
        return self._began + self.wait[0] - asyncio.get_running_loop().time()

    def renew(self) -> bool:
        """Size the wait again; whether it grew."""
        longer = self._longer() if self._longer is not None else self.wait[0]
        if longer <= self.wait[0]:
            return False
        self.wait[0] = longer
        if self._extended is not None:
            self._extended(self.left())
        return True

    def for_a_correction(self) -> float:
        """The seconds a correction started now may take."""
        return self.left() - min(MARGIN_SECONDS, self.wait[0] / 10)

    def too_short(self) -> bool:
        """Whether that is under the shortest turn a model is given, or a tenth of a short wait."""
        return self.for_a_correction() < min(MIN_TURN_DEADLINE_SECONDS, self.wait[0] / 10)


_CLOCK: ContextVar[RoundClock | None] = ContextVar("malspark_report_round_clock", default=None)


@contextlib.contextmanager
def round_clock(clock: RoundClock | None) -> Iterator[None]:
    """Make ``clock`` the one the corrections made inside the block are held to."""
    token = _CLOCK.set(clock)
    ends = None if clock is None else lambda: time.monotonic() + clock.left()
    try:
        # A lost connection is not waited for past the round's end either.
        with answered_by(ends):
            yield
    finally:
        reset_in_own_context(_CLOCK, token)


@contextlib.asynccontextmanager
async def _held() -> AsyncIterator[None]:
    """Hold the block to what the round's clock leaves a correction, :class:`TimeoutError` past it.

    :class:`NoTimeLeft`, with nothing run, where that is too short for an answer.
    """
    clock = _CLOCK.get()
    if clock is None:
        yield
        return
    while clock.too_short():
        if not clock.renew():
            raise NoTimeLeft(
                f"{max(0.0, clock.left()):.0f} s were left of the {clock.wait[0]:.0f} s "
                "its round may take"
            )
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(None) as limit:
        timer: asyncio.TimerHandle

        def _due() -> None:
            nonlocal timer
            # The wait may have grown meanwhile, or grow now.
            if clock.for_a_correction() > 0 or clock.renew():
                timer = loop.call_later(max(0.0, clock.for_a_correction()), _due)
            else:
                limit.reschedule(loop.time())

        timer = loop.call_later(clock.for_a_correction(), _due)
        try:
            yield
        finally:
            timer.cancel()


def correction_held(run: Callable[[Any], Awaitable[Any]]) -> Callable[[Any], Awaitable[Any]]:
    """``run`` for ``validation.retry_with_feedback``: each call after an answer is held.

    The first call is the round's own and has its whole wait.
    """
    answered = False

    async def _run(turns: Any) -> Any:
        nonlocal answered
        if answered:
            async with _held():
                return await run(turns)
        reply = await run(turns)
        answered = True
        return reply

    return _run
