"""A program a tool server runs ends when the call that started it has nobody waiting.

Over streamable HTTP with no session kept, a server is told only by the call's
own connection closing. A cancelled call, a call past the client's time limit
and a client process that was killed all close it; the session and its other
calls go on.

A real server process runs here, built on the sidecars' shared base
(``services/cli-sidecar``), and a real child that sleeps. Every wait is bounded
and whatever a failed test would leave is killed by the fixture.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.agents.request_streams import EndableRequests
from malspark.providers.server_guard import ServerGuard
from tests.unit._process_table import running

pytestmark = [pytest.mark.posix, pytest.mark.slow]

ROOT = Path(__file__).resolve().parents[3]
SERVER = """
import sys
sys.path.insert(0, {shared!r})
import cli_sidecar as sidecar
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("waiting", stateless_http=True)
PROGRAM = sidecar.Program("waiter", ("/bin/sh", {script!r}), "none")

@mcp.tool()
async def wait_long(mark: str) -> dict:
    async def work():
        return {{"code": (await sidecar.run(PROGRAM, [mark])).returncode}}
    return await sidecar.answering("wait_long", work)

@mcp.tool()
def quick() -> str:
    return "here"

sidecar.serve(mcp, [])
"""
CLIENT = """
import asyncio, sys
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main():
    async with streamablehttp_client(sys.argv[1]) as (read, write, _sid):
        async with ClientSession(read, write) as session:
            await session.initialize()
            await session.call_tool("wait_long", {"mark": sys.argv[2]})

asyncio.run(main())
"""


def _until(true: Callable[[], bool], seconds: float = 10.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if true():
            return True
        time.sleep(0.05)
    return true()


class _Server:
    def __init__(self, url: str, here: Path, process: subprocess.Popen[bytes]) -> None:
        self.url, self.here, self.process = url, here, process

    def mark(self, name: str) -> str:
        return str(self.here / f"{name}.pid")

    def child(self, name: str) -> int:
        """The pid of the program the call ``name`` started, once it runs."""
        mark = Path(self.mark(name))
        assert _until(lambda: mark.exists() and mark.read_text().strip() != ""), "it never started"
        return int(mark.read_text())


@pytest.fixture
def server(tmp_path: Path) -> Iterator[_Server]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    script = tmp_path / "waiter.sh"
    script.write_text('echo $$ > "$1.new"\nmv "$1.new" "$1"\nsleep 120\n', encoding="utf-8")
    source = tmp_path / "server.py"
    shared = str(ROOT / "services" / "cli-sidecar")
    source.write_text(SERVER.format(shared=shared, script=str(script)), encoding="utf-8")
    env = {"PATH": os.environ["PATH"], "MCP_BIND_ADDRESS": "127.0.0.1", "MCP_PORT": str(port)}
    process = subprocess.Popen(  # noqa: S603 — this interpreter and a file written above
        [sys.executable, str(source)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    def listens() -> bool:
        with socket.socket() as probe:
            probe.settimeout(0.5)
            return probe.connect_ex(("127.0.0.1", port)) == 0

    try:
        assert _until(listens, 30.0), "the server did not come up"
        yield _Server(f"http://127.0.0.1:{port}/mcp", tmp_path, process)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(10)
        for mark in tmp_path.glob("*.pid"):
            with contextlib.suppress(ProcessLookupError, ValueError):
                os.killpg(int(mark.read_text()), signal.SIGKILL)


def _with_toolkit(server: _Server, scenario: Callable[[dict[str, Any]], Awaitable[Any]],
                  guard: ServerGuard | None = None) -> Any:  # fmt: skip
    async def main() -> Any:
        toolkit = MCPLangChainToolkit(transport="http", http_url=server.url, guard=guard)
        await toolkit.initialize()
        try:
            return await scenario({tool.name: tool for tool in toolkit.get_tools()})
        finally:
            await toolkit.cleanup()

    return asyncio.run(asyncio.wait_for(main(), 60))


def test_a_cancelled_call_ends_its_program_and_the_session_goes_on(server: _Server) -> None:
    async def scenario(tools: dict[str, Any]) -> str:
        call = asyncio.create_task(tools["wait_long"].ainvoke({"mark": server.mark("a")}))
        pid = await asyncio.to_thread(server.child, "a")
        assert running(pid)
        call.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await call
        assert await asyncio.to_thread(_until, lambda: not running(pid)), "its program runs on"
        return str(await tools["quick"].ainvoke({}))

    assert "here" in _with_toolkit(server, scenario)


def test_a_call_past_the_client_s_limit_ends_its_program(server: _Server) -> None:
    guard = ServerGuard("waiting")
    guard.call_timeout = lambda _tool: 2.0  # type: ignore[method-assign,assignment]

    async def scenario(tools: dict[str, Any]) -> tuple[str, str]:
        answer = str(await tools["wait_long"].ainvoke({"mark": server.mark("a")}))
        pid = await asyncio.to_thread(server.child, "a")
        assert await asyncio.to_thread(_until, lambda: not running(pid)), "its program runs on"
        return answer, str(await tools["quick"].ainvoke({}))

    answer, after = _with_toolkit(server, scenario, guard)

    assert "error" in answer and "here" in after


def test_one_call_that_is_left_leaves_another_running(server: _Server) -> None:
    async def scenario(tools: dict[str, Any]) -> bool:
        calls = [
            asyncio.create_task(tools["wait_long"].ainvoke({"mark": server.mark(name)}))
            for name in ("a", "b")
        ]
        left = await asyncio.to_thread(server.child, "a")
        kept = await asyncio.to_thread(server.child, "b")
        calls[0].cancel()
        assert await asyncio.to_thread(_until, lambda: not running(left))
        still = running(kept)
        calls[1].cancel()
        await asyncio.gather(*calls, return_exceptions=True)
        assert await asyncio.to_thread(_until, lambda: not running(kept))
        return still

    assert _with_toolkit(server, scenario) is True


def test_a_client_that_was_killed_ends_its_program(server: _Server) -> None:
    client = subprocess.Popen(  # noqa: S603 — this interpreter and a script written above
        [sys.executable, "-c", CLIENT, server.url, server.mark("a")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        pid = server.child("a")
        assert running(pid)
        client.kill()
        assert _until(lambda: not running(pid)), "its program runs on"
    finally:
        client.kill()
        client.wait(10)


KEEPS_SESSIONS = """
import sys
from pathlib import Path
import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.streamable_http import EventMessage, EventStore

asked = Path(sys.argv[2])

class Store(EventStore):
    def __init__(self):
        self.events = []
    async def store_event(self, stream_id, message):
        self.events.append((stream_id, message))
        return str(len(self.events))
    async def replay_events_after(self, last_event_id, send_callback):
        stream = self.events[int(last_event_id) - 1][0]
        return stream

mcp = FastMCP("keeps", host="127.0.0.1", port=int(sys.argv[1]), event_store=Store())

@mcp.tool()
async def slow() -> str:
    try:
        asked.with_suffix(".started").touch()
        await anyio.sleep(120)
    finally:
        asked.with_suffix(".ended").touch()
    return "late"

@mcp.tool()
def quick() -> str:
    return "here"

app = mcp.streamable_http_app()

async def noting(scope, receive, send):
    if scope["type"] == "http" and scope["method"] == "GET":
        if any(name == b"last-event-id" for name, _ in scope["headers"]):
            with asked.open("a") as fh:
                fh.write("resumed\\n")
    await app(scope, receive, send)

import uvicorn
uvicorn.run(noting, host="127.0.0.1", port=int(sys.argv[1]), log_level="error")
"""


def test_a_server_that_keeps_a_session_is_told_by_the_notice_alone(tmp_path: Path) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    source, asked = tmp_path / "keeps.py", tmp_path / "asked"
    source.write_text(KEEPS_SESSIONS, encoding="utf-8")
    process = subprocess.Popen(  # noqa: S603 — this interpreter and a file written above
        [sys.executable, str(source), str(port), str(asked)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def listens() -> bool:
        with socket.socket() as each:
            each.settimeout(0.5)
            return each.connect_ex(("127.0.0.1", port)) == 0

    async def scenario(tools: dict[str, Any]) -> str:
        call = asyncio.create_task(tools["slow"].ainvoke({}))
        assert await asyncio.to_thread(_until, asked.with_suffix(".started").exists)
        call.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await call
        assert await asyncio.to_thread(_until, asked.with_suffix(".ended").exists), "not told"
        # Longer than the library waits before it asks for the rest of a stream.
        await asyncio.sleep(3)
        return str(await tools["quick"].ainvoke({}))

    try:
        assert _until(listens, 30.0), "the server did not come up"
        server = _Server(f"http://127.0.0.1:{port}/mcp", tmp_path, process)
        assert "here" in _with_toolkit(server, scenario)
        assert not asked.exists(), "nobody asks for the rest of a call that was left"
    finally:
        process.kill()
        process.wait(10)


def test_a_request_is_let_go_of_when_its_response_is_closed() -> None:
    requests = EndableRequests()
    requests.begin(1)
    requests.closed(1)
    assert requests._sent == {}
    requests.end(2)
    assert requests.begin(2).ended, "one ended before it was sent is ended from its start"


def test_a_request_on_a_kept_session_is_left_as_it_is() -> None:
    requests = EndableRequests()
    requests.session_id = lambda: "a session"
    held = requests.begin(1)
    requests.end(1)
    assert not held.ended
