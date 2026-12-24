"""A connection to a tool server is opened, kept and closed by one task of its own.

The library's cancel scopes cancel the task that entered them and can only be
left by it. So no caller enters them: a server that dies cancels nobody who
opened or uses it, a close may be asked from any task, any loop and any number
of times, a caller cancelled while it connects leaves nothing behind, and a
connection still open when its loop ends is closed with it.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from malspark.agents.connection_owner import _OWNERS, ConnectionOwner
from malspark.agents.mcp_client import MCPLangChainToolkit
from tests.unit._process_table import running

# A stdio server that writes its pid; ``mute`` never answers the handshake.
SERVER = """
import os, sys, time
from pathlib import Path
here = Path(sys.argv[1])
(here / "new").write_text(str(os.getpid()))
(here / "new").rename(here / "pid")
if sys.argv[2] == "mute":
    time.sleep(120)
import anyio
from mcp.server.fastmcp import FastMCP
app = FastMCP("stub")

@app.tool()
def ping() -> str:
    return "pong"

@app.tool()
async def wait() -> str:
    (here / "waiting").touch()
    await anyio.sleep(120)
    return "late"

app.run()
"""


def _run(scenario: Callable[[], Awaitable[Any]]) -> Any:
    async def bounded() -> Any:
        return await asyncio.wait_for(scenario(), 40)

    return asyncio.run(bounded())


class _Contexts:
    """A connection of two contexts that notes the task each was entered and left in."""

    def __init__(self, during: Callable[[], Awaitable[None]] | None = None) -> None:
        self.during = during
        self.entered: list[Any] = []
        self.left: list[Any] = []
        self.group: Any = None

    @asynccontextmanager
    async def _one(self) -> AsyncIterator[None]:
        self.entered.append(asyncio.current_task())
        try:
            async with anyio.create_task_group() as self.group:
                yield
        finally:
            self.left.append(asyncio.current_task())

    async def connect(self, stack: AsyncExitStack[Any]) -> str:
        await stack.enter_async_context(self._one())
        await stack.enter_async_context(self._one())
        if self.during is not None:
            await self.during()
        return "listed"


class TestTheOwner:
    def test_it_enters_and_leaves_every_context_itself(self) -> None:
        async def scenario() -> None:
            held = _Contexts()
            owner = ConnectionOwner(held.connect, "stub")
            assert await owner.open() == "listed"
            assert not owner.ended and held.left == []
            await asyncio.gather(*(asyncio.create_task(owner.close()) for _ in range(3)))
            await owner.close()
            assert owner.ended
            assert len(held.left) == 2
            assert {*held.entered, *held.left} == {owner._task}
            assert owner._task is not asyncio.current_task() and not _OWNERS

        _run(scenario)

    def test_an_end_from_the_other_side_cancels_the_owner_alone(self) -> None:
        async def scenario() -> None:
            held = _Contexts()
            owner = ConnectionOwner(held.connect, "stub")
            await owner.open()
            held.group.cancel_scope.cancel()
            await asyncio.sleep(0.1)
            assert owner.ended and len(held.left) == 2 and not _OWNERS
            me = asyncio.current_task()
            assert me is not None and me.cancelling() == 0

        _run(scenario)

    def test_a_failure_while_it_connects_reaches_the_opener_with_nothing_left(self) -> None:
        async def refuses() -> None:
            raise ValueError("no such server")

        async def scenario() -> None:
            held = _Contexts(refuses)
            with pytest.raises(ValueError, match="no such server"):
                await ConnectionOwner(held.connect, "stub").open()
            assert len(held.left) == 2 and not _OWNERS

        _run(scenario)

    def test_an_opener_cancelled_while_it_connects_takes_it_along(self) -> None:
        async def scenario() -> None:
            held = _Contexts(lambda: asyncio.sleep(60))
            opening = asyncio.create_task(ConnectionOwner(held.connect, "stub").open())
            await asyncio.sleep(0.05)
            opening.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opening
            assert opening.cancelled() and len(held.left) == 2 and not _OWNERS

        _run(scenario)

    def test_one_closed_while_it_connects_says_so_to_its_opener(self) -> None:
        async def scenario() -> None:
            held = _Contexts(lambda: asyncio.sleep(60))
            owner = ConnectionOwner(held.connect, "stub")
            opening = asyncio.create_task(owner.open())
            await asyncio.sleep(0.05)
            await owner.close()
            with pytest.raises(ConnectionError, match="closed while it was opened"):
                await opening
            assert len(held.left) == 2

        _run(scenario)

    def test_one_closed_before_its_owner_began_says_so_to_its_opener(self) -> None:
        async def scenario() -> None:
            held = _Contexts()
            owner = ConnectionOwner(held.connect, "stub")
            opening = asyncio.create_task(owner.open())
            await asyncio.gather(asyncio.create_task(owner.close()))
            with pytest.raises(ConnectionError, match="closed while it was opened"):
                await asyncio.wait_for(opening, 5)
            assert held.entered == [] and not _OWNERS

        _run(scenario)

    def test_a_close_that_is_no_longer_waited_for_is_finished_all_the_same(self) -> None:
        async def slow(stack: AsyncExitStack[Any]) -> None:
            stack.push_async_callback(asyncio.sleep, 0.3)

        async def scenario() -> None:
            owner = ConnectionOwner(slow, "stub")
            await owner.open()
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(owner.close(), 0.05)
            assert owner._task is not None and not owner._task.done()
            await owner.close()
            assert owner._task.done() and not owner._task.cancelled()

        _run(scenario)

    def test_a_close_from_another_loop_is_carried_out_on_the_owner_s(self) -> None:
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever, daemon=True)
        thread.start()
        try:
            held = _Contexts()
            owner = ConnectionOwner(held.connect, "stub")
            asyncio.run_coroutine_threadsafe(owner.open(), loop).result(10)
            _run(owner.close)
            assert len(held.left) == 2 and set(held.left) == {owner._task}
        finally:
            loop.call_soon_threadsafe(loop.stop)
            thread.join(10)
            loop.close()
        # Its loop is gone: there is nothing left to close, and nothing to wait for.
        _run(owner.close)

    def test_a_loop_that_ends_ends_it_too(self) -> None:
        held = _Contexts()
        owner = ConnectionOwner(held.connect, "stub")
        _run(owner.open)
        assert owner.ended and len(held.left) == 2 and not _OWNERS


@pytest.fixture
def stub(tmp_path: Path) -> Iterator[Callable[[str], MCPLangChainToolkit]]:
    script = tmp_path / "server.py"
    script.write_text(SERVER, encoding="utf-8")

    def made(manner: str = "") -> MCPLangChainToolkit:
        args = [str(script), str(tmp_path), manner]
        return MCPLangChainToolkit(StdioServerParameters(command=sys.executable, args=args))

    yield made
    pid = tmp_path / "pid"
    if pid.exists():
        with suppress(ProcessLookupError):
            os.kill(int(pid.read_text()), getattr(signal, "SIGKILL", signal.SIGTERM))


async def _appears(path: Path) -> None:
    for _ in range(400):
        if path.exists():
            return
        await asyncio.sleep(0.05)
    pytest.fail(f"{path.name} never appeared")


async def _gone(pid: Path) -> None:
    """The process ``pid`` names has ended, and no owner is left to wait for it."""
    for _ in range(200):
        if not running(int(pid.read_text())) and not _OWNERS:
            return
        await asyncio.sleep(0.05)
    pytest.fail("the server's process, or its owner, is still there")


class TestAStdioServer:
    def test_a_caller_cancelled_in_the_handshake_leaves_no_process(
        self, stub: Any, tmp_path: Path
    ) -> None:
        async def scenario() -> None:
            toolkit = stub("mute")
            opening = asyncio.create_task(toolkit.initialize())
            await _appears(tmp_path / "pid")
            opening.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opening
            assert not running(int((tmp_path / "pid").read_text()))
            assert asyncio.all_tasks() == {asyncio.current_task(), *_waiters()}

        _run(scenario)

    def test_an_opener_cancelled_twice_leaves_the_close_to_finish(
        self, stub: Any, tmp_path: Path
    ) -> None:
        async def scenario() -> None:
            opening = asyncio.create_task(stub("mute").initialize())
            await _appears(tmp_path / "pid")
            for _ in range(2):
                opening.cancel()
                await asyncio.sleep(0.3)
            with pytest.raises(asyncio.CancelledError):
                await opening
            await _gone(tmp_path / "pid")

        _run(scenario)

    def test_an_opener_cancelled_while_a_failed_connect_unwinds_leaves_no_process(
        self, tmp_path: Path, stub: Any
    ) -> None:
        started = stub("mute").server_params

        async def fails(stack: AsyncExitStack[Any]) -> None:
            await stack.enter_async_context(stdio_client(started))
            await _appears(tmp_path / "pid")
            raise ValueError("no such server")

        async def scenario() -> None:
            owner = ConnectionOwner(fails, "stub")
            opening = asyncio.create_task(owner.open())
            while not owner.ended:
                await asyncio.sleep(0.02)
            opening.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opening
            await _gone(tmp_path / "pid")

        _run(scenario)

    def test_a_loop_that_ends_with_it_open_reaps_its_process(
        self, stub: Any, tmp_path: Path
    ) -> None:
        _run(stub().initialize)
        assert not running(int((tmp_path / "pid").read_text()))

    def test_a_call_in_flight_is_answered_when_the_connection_is_closed(
        self, stub: Any, tmp_path: Path
    ) -> None:
        async def scenario() -> tuple[str, float]:
            toolkit = stub()
            await toolkit.initialize()
            tools = {tool.name: tool for tool in toolkit.get_tools()}
            call = asyncio.create_task(tools["wait"].ainvoke({}))
            await _appears(tmp_path / "waiting")
            began = time.monotonic()
            await toolkit.cleanup()
            return str(await call), time.monotonic() - began

        answer, took = _run(scenario)
        assert "Connection closed" in answer and took < 20

    def test_the_library_still_keeps_its_waiting_calls_where_they_are_looked_for(self) -> None:
        assert ClientSession(None, None)._response_streams == {}  # type: ignore[arg-type]


def _waiters() -> set[Any]:
    """The bounded run's own outer task."""
    return {task for task in asyncio.all_tasks() if "bounded" in repr(task.get_coro())}


@pytest.fixture
def slams() -> Iterator[int]:
    """The port of a peer that takes a connection and closes it at once."""
    with socket.create_server(("127.0.0.1", 0)) as listening:

        def serve() -> None:
            with suppress(OSError):
                while True:
                    listening.accept()[0].close()

        threading.Thread(target=serve, daemon=True).start()
        yield listening.getsockname()[1]
        with suppress(OSError):
            listening.shutdown(socket.SHUT_RDWR)


def test_a_transport_that_dies_while_it_connects_is_the_failure_it_was(slams: int) -> None:
    """The cancellation the transport raised, which the loop boundary names; no cancel of ours."""

    async def scenario() -> None:
        toolkit = MCPLangChainToolkit(transport="http", http_url=f"http://127.0.0.1:{slams}/mcp")
        with pytest.raises(asyncio.CancelledError):
            await toolkit.initialize()
        me = asyncio.current_task()
        assert me is not None and me.cancelling() == 0
        assert not _OWNERS
        await toolkit.cleanup()

    _run(scenario)
