"""A run nobody waits for has every child killed, one it starts afterwards included.

The same run asked for again is another execution: its children are its own. A
tool published off its server's event loop leaves the loop free, joins an
identical call, and is still the plain function to the code that calls it.
"""

from __future__ import annotations

import asyncio
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from malspark.tools import children
from tests.unit._process_table import running

WAIT_S = 10.0


async def _until(event: threading.Event) -> None:
    assert await asyncio.to_thread(event.wait, WAIT_S)


async def _leave(call: asyncio.Future[Any]) -> None:
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call


class TestAChildStartedLate:
    def test_it_is_killed_as_it_registers(self) -> None:
        begun, left, ended = threading.Event(), threading.Event(), threading.Event()
        killed: list[str] = []

        def work() -> None:
            begun.set()
            left.wait(WAIT_S)
            children.register(lambda: killed.append("late"))
            ended.set()

        async def scenario() -> None:
            call = asyncio.ensure_future(children.joined(("floss", "late"), work))
            await _until(begun)
            await _leave(call)
            left.set()
            await _until(ended)

        asyncio.run(scenario())
        assert killed == ["late"]

    def test_the_next_run_of_the_same_call_keeps_its_own(self) -> None:
        begun, left, ended = threading.Event(), threading.Event(), threading.Event()
        killed: list[str] = []

        def first() -> None:
            begun.set()
            left.wait(WAIT_S)
            children.register(lambda: killed.append("first"))
            ended.set()

        def second() -> str:
            children.register(lambda: killed.append("second"))
            left.set()
            ended.wait(WAIT_S)
            return "answer"

        async def scenario() -> str:
            call = asyncio.ensure_future(children.joined(("floss", "again"), first))
            await _until(begun)
            await _leave(call)
            return str(await children.joined(("floss", "again"), second))

        assert asyncio.run(scenario()) == "answer"
        assert killed == ["first"]


def _published(function: Callable[..., Any]) -> tuple[Any, Any]:
    """What the server was given for ``function``, and what its module keeps."""
    given: list[Any] = []
    kept = children.off_the_loop(given.append, "reading")(function)
    (awaited,) = given
    return awaited, kept


class TestAToolOffTheLoop:
    def test_the_loop_is_free_while_it_reads(self) -> None:
        release = threading.Event()

        def reading(path: str = "") -> str:
            return path if release.wait(WAIT_S) else "the loop was held"

        awaited, kept = _published(reading)
        assert kept is reading
        assert asyncio.iscoroutinefunction(awaited) and awaited.__name__ == "reading"

        async def scenario() -> str:
            call = asyncio.ensure_future(awaited(path="a.bin"))
            await asyncio.sleep(0.05)
            release.set()  # Reached only by a loop the reading does not hold.
            return str(await call)

        assert asyncio.run(scenario()) == "a.bin"

    @pytest.mark.posix
    def test_the_child_of_a_reading_its_caller_left_is_killed(self) -> None:
        pids: list[int] = []
        begun = threading.Event()

        def reading() -> int:
            process = subprocess.Popen(["sleep", "30"], start_new_session=True)  # noqa: S607
            pids.append(process.pid)
            children.register(lambda: children.kill_process_group(process.pid))
            begun.set()
            return process.wait()

        awaited, _kept = _published(reading)

        async def scenario() -> None:
            call = asyncio.ensure_future(awaited())
            await _until(begun)
            await _leave(call)

        asyncio.run(scenario())
        deadline = time.monotonic() + WAIT_S
        while running(pids[0]) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not running(pids[0])
