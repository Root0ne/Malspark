"""A tool server whose process or connection ended is attached again on its tools' next use.

The tools an agent holds stay the objects they were and read the session when
they are called, so the agent notices one failed call and no more. What the
server lists and says of itself is read again, and a file it takes somewhere else
is used there. A server whose process ended is noticed while a process it started
still holds its output, and one whose launcher ended goes on being used. Callers that
find the server gone together cause one attach. A server that does not come
back is rested by its breaker as any failing one is. What was open on the old
process is opened again, or its note is dropped, never assumed.

A real server runs here: a small one of its own, over stdio, and over HTTP
where that differs.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from anyio import BrokenResourceError
from mcp import McpError
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.types import ErrorData

from malspark.agents.mcp_client import (
    SESSION_TERMINATED,
    MCPLangChainToolkit,
    _has_ended,
    _process_behind,
    _session_unusable,
)
from malspark.agents.sample_staging import forget_job, paths_now, stage_sample
from malspark.core.config import MCPServerConfig, Settings
from malspark.providers.sample_open import SampleNotes
from malspark.providers.server_guard import transport_failure
from malspark.providers.servers import ServerRegistry
from tests.unit._process_table import running

SERVER = "kit"
OTHER = "other"
SOURCE = """
import base64, json, os, subprocess, sys, time
from pathlib import Path
import anyio
from mcp.server.fastmcp import FastMCP

here = Path(sys.argv[1])
launches = here / "launches"
with launches.open("a") as fh:
    fh.write(f"{os.getpid()}\\n")
if (here / "stay-down").exists():
    sys.exit(3)
if (here / "mute").exists():
    time.sleep(120)
port = int(sys.argv[2]) if len(sys.argv) > 2 else 0
if (here / "without-leave").exists():
    HIDDEN = {"leave"}
else:
    HIDDEN = {"arrived"}
mcp = FastMCP("kit", host="127.0.0.1", port=port, stateless_http=True)

@mcp.tool()
def pid() -> str:
    return f"pid {os.getpid()}"

@mcp.tool()
def leave() -> str:
    os._exit(0)

@mcp.tool()
def arrived() -> str:
    return "arrived"

@mcp.tool()
def leave_with_a_child(input_too: bool = True) -> str:
    sleeps = [sys.executable, "-c", "import time; time.sleep(60)"]
    child = subprocess.Popen(sleeps, stdin=None if input_too else subprocess.DEVNULL)
    (here / "child").write_text(str(child.pid))
    os._exit(0)

@mcp.tool()
def capabilities() -> str:
    if (here / "no-manifest").exists():
        return "not a manifest"
    gone = (here / "without-pid").exists()
    tools = [{"name": "pid", "available": not gone, "reason": "its program is missing"}]
    return json.dumps({"server": "kit", "version": "1", "tools": tools})

@mcp.tool()
def names(path: str, others: list[str] = []) -> str:
    return " ".join([path, *others])

@mcp.tool()
def open_program(path: str) -> str:
    with (here / "opened").open("a") as fh:
        fh.write(f"{os.getpid()} {path}\\n")
    if (here / "refuse").exists():
        return json.dumps({"error": {"code": "no_such_file", "message": "not there"}})
    return json.dumps({"opened": path})

@mcp.tool()
async def slow() -> str:
    (here / "slow").touch()
    with anyio.move_on_after(120):
        while not (here / "go-on").exists():
            await anyio.sleep(0.05)
    return f"late {os.getpid()}"

@mcp.tool()
def put_sample(filename: str, content_b64: str, sha256: str = "") -> str:
    (here / f"staged-{os.getpid()}").write_bytes(base64.b64decode(content_b64))
    folder = "/elsewhere" if (here / "moved").exists() else "/staged"
    return json.dumps({"path": f"{folder}/{filename}", "sha256": sha256})

for hidden in HIDDEN:
    mcp.remove_tool(hidden)
mcp.run(transport="streamable-http" if port else "stdio")
"""
# Starts the server on its own streams, and ends once a call of ``slow`` is under way.
LAUNCHER = """
import subprocess, sys, time
from pathlib import Path

subprocess.Popen([sys.executable, *sys.argv[1:]], stdin=sys.stdin, stdout=sys.stdout)
while not (Path(sys.argv[2]) / "slow").exists():
    time.sleep(0.05)
"""
PATH = "/samples/a.bin"


def _bounded(scenario: Any, seconds: float = 60.0) -> Any:
    """Run ``scenario`` on a loop of its own, failing rather than hanging past ``seconds``."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = asyncio.run(asyncio.wait_for(scenario(), seconds))
        except BaseException as exc:  # noqa: BLE001 — raised again on the test's thread
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds + 15)
    assert not thread.is_alive(), "the scenario did not end"
    if "error" in box:
        raise box["error"]
    return box["result"]


def _script(folder: Path, name: str = "server.py", source: str = SOURCE) -> Path:
    script = folder / name
    script.write_text(source, encoding="utf-8")
    return script


async def _until(true: Callable[[], bool]) -> None:
    for _ in range(400):
        if true():
            return
        await asyncio.sleep(0.05)
    pytest.fail("it never came")


class _Kit:
    """The server attached for one agent, and what it left on disk."""

    def __init__(self, here: Path, *others: Path, url: str = "", launcher: str = "") -> None:
        self.here = here
        settings = Settings(_env_file=None)
        settings.mcp.servers = {}
        for name, folder in zip((SERVER, OTHER), (here, *others), strict=False):
            args = [str(_script(folder)), str(folder)]
            if launcher:
                args.insert(0, str(_script(folder, "launcher.py", launcher)))
            where: dict[str, Any] = (
                {"transport": "http", "url": url}
                if url
                else {"command": sys.executable, "args": args}
            )
            settings.mcp.servers[name] = MCPServerConfig(
                enabled=True,
                agents=["network"],
                sample_open={
                    "open_tool": "open_program",
                    "path_argument": "path",
                    # Over HTTP other jobs share the server: these read no job's program.
                    "job_safe_tools": ["pid"],
                },
                **where,
            )
        self.registry = ServerRegistry(settings)
        self.tools: dict[str, Any] = {}

    async def __aenter__(self) -> _Kit:
        tools, reasons = await self.registry.atools_for("network", "job-1")
        assert reasons == []
        self.tools = {tool.name: tool for tool in tools}
        self.of = {
            name: {t.name: t for t in self.registry.get(name).tools()}
            for name in self.registry._settings.mcp.servers
        }
        return self

    async def __aexit__(self, *_exc: object) -> None:
        for handle in self.registry.still_open():
            await handle.aclose()

    async def ask(self, tool: str, **args: Any) -> str:
        return str(await self.tools[tool].ainvoke(args))

    @property
    def launches(self) -> list[int]:
        return [int(line) for line in (self.here / "launches").read_text().split()]

    @property
    def opened(self) -> list[str]:
        return (self.here / "opened").read_text().splitlines()

    @property
    def notes(self) -> SampleNotes:
        return self.registry.sample_notes

    @property
    def key(self) -> str:
        return self.registry.still_open()[0].note_key


class TestAProcessThatEnded:
    def test_one_call_fails_and_the_next_finds_the_server_again(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[_Kit, str, str, str]:
            async with _Kit(tmp_path) as kit:
                before = await kit.ask("pid")
                failed = await kit.ask("leave")
                return kit, before, failed, await kit.ask("pid")

        kit, before, failed, after = _bounded(scenario)

        first, second = kit.launches
        assert f"pid {first}" in before
        assert "the next call to this server connects again" in failed
        assert f"pid {second}" in after, "the tool the agent held reached the new process"
        assert not running(first) and not running(second), "no process is left behind"

    def test_callers_that_find_it_gone_together_attach_it_once(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[_Kit, list[str]]:
            async with _Kit(tmp_path) as kit:
                await kit.ask("leave")
                return kit, await asyncio.gather(*(kit.ask("pid") for _ in range(3)))

        kit, answers = _bounded(scenario)

        assert len(kit.launches) == 2
        assert all(f"pid {kit.launches[1]}" in answer for answer in answers)

    def test_a_server_that_stays_down_is_rested_by_its_breaker(self, tmp_path: Path) -> None:
        asks = 8

        async def scenario() -> tuple[_Kit, list[str], int]:
            async with _Kit(tmp_path) as kit:
                await kit.ask("leave")
                (tmp_path / "stay-down").touch()
                answers = [await kit.ask("pid") for _ in range(asks)]
                breaker = kit.registry._settings.mcp.breaker.failures_to_open
                return kit, answers, breaker

        kit, answers, failures = _bounded(scenario)

        assert not any("pid " in answer and "error" not in answer for answer in answers)
        assert len(kit.launches) <= 1 + failures < asks, "the breaker bounds the attaches"
        assert not any(running(pid) for pid in kit.launches)

    def test_the_lost_call_is_said_to_be_one_that_may_have_been_carried_out(
        self, tmp_path: Path
    ) -> None:
        async def scenario() -> tuple[str, str]:
            async with _Kit(tmp_path) as kit:
                failed = await kit.ask("leave")
                (tmp_path / "stay-down").touch()
                return failed, await kit.ask("pid")

        failed, unsent = _bounded(scenario)

        assert "What was open or changed on the old connection may be gone" in failed
        assert "may or may not have been carried out: check before repeating one" in failed
        assert "This call was not sent" in unsent and "carried out" not in unsent

    def test_a_close_while_it_is_attached_again_answers_the_call_and_leaves_no_process(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def scenario() -> tuple[_Kit, str, list[bool]]:
            async with _Kit(tmp_path) as kit:
                try:
                    await kit.ask("leave")
                    # The next process never answers the handshake.
                    (tmp_path / "mute").touch()
                    waiting = asyncio.create_task(kit.ask("pid"))
                    await _until(lambda: len(kit.launches) == 2)
                    for handle in kit.registry.still_open():
                        await handle.aclose()
                    answer = await asyncio.wait_for(waiting, 10)
                    return kit, answer, [running(pid) for pid in kit.launches]
                finally:
                    for pid in kit.launches:
                        if running(pid):
                            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))

        kit, answer, alive = _bounded(scenario)

        assert "error" in answer and "pid " not in answer
        assert len(kit.launches) == 2 and alive == [False, False]
        # The close ended the process itself; nothing had to be killed for it to finish.
        assert "killed so its transport can finish" not in caplog.text
        assert "MCP cleanup failed" not in caplog.text

    def test_a_second_call_in_flight_is_answered_too(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[str, str]:
            async with _Kit(tmp_path) as kit:
                other = asyncio.create_task(kit.ask("slow"))
                await _until((tmp_path / "slow").exists)
                await kit.ask("leave")
                return await other, await kit.ask("pid")

        waiting, after = _bounded(scenario)

        assert "error" in waiting and "connects again" in waiting
        assert "pid " in after

    def test_it_touches_neither_its_opener_nor_the_servers_opened_beside_it(
        self, tmp_path: Path
    ) -> None:
        here, beside = tmp_path / "one", tmp_path / "two"
        here.mkdir()
        beside.mkdir()

        async def scenario() -> tuple[str, str, str, str, int]:
            async with _Kit(here, beside) as kit:
                first, second = kit.of[SERVER], kit.of[OTHER]
                before = str(await second["pid"].ainvoke({}))
                await first["leave"].ainvoke({})
                again = str(await first["pid"].ainvoke({}))
                after = str(await second["pid"].ainvoke({}))
                await asyncio.sleep(0.1)
                me = asyncio.current_task()
                assert me is not None
                return before, again, after, (here / "launches").read_text(), me.cancelling()

        before, again, after, launches, cancelling = _bounded(scenario)

        assert f"pid {launches.split()[1]}" in again
        assert "pid " in before and before == after, "the other one was never touched"
        assert cancelling == 0


class TestOverHttp:
    def test_a_server_that_came_back_is_found_again(self, tmp_path: Path) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        script = _script(tmp_path)
        # What was started may be a launcher of the interpreter that serves, so the
        # server is known by the pid it wrote itself.
        started: list[subprocess.Popen[bytes]] = []
        ended: list[int] = []

        def serving() -> list[int]:
            noted = tmp_path / "launches"
            return [int(line) for line in noted.read_text().split()] if noted.exists() else []

        def end(pid: int) -> None:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            ended.append(pid)

        def listens() -> bool:
            with socket.socket() as asked:
                asked.settimeout(0.5)
                return asked.connect_ex(("127.0.0.1", port)) == 0

        async def start() -> int:
            started.append(
                subprocess.Popen(  # noqa: S603 — this interpreter and a file written above
                    [sys.executable, str(script), str(tmp_path), str(port)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            await _until(listens)
            return serving()[-1]

        async def scenario() -> tuple[int, int, str, list[str]]:
            first = await start()
            async with _Kit(tmp_path, url=f"http://127.0.0.1:{port}/mcp") as kit:
                before = await kit.ask("pid")
                end(first)
                await asyncio.to_thread(started[0].wait, 10)
                await _until(lambda: not listens())
                second = await start()
                return first, second, before, [await kit.ask("pid") for _ in range(2)]

        try:
            first, second, before, after = _bounded(scenario)
        finally:
            for pid in serving():
                if pid not in ended:
                    with contextlib.suppress(OSError):
                        end(pid)
            for process in started:
                process.kill()
                process.wait(10)

        assert first != second
        assert f"pid {first}" in before
        assert f"pid {second}" in after[-1], "at most one call notices"


class TestWhatWasStaged:
    def test_the_sample_is_staged_again_before_the_next_call(self, tmp_path: Path) -> None:
        sample = tmp_path / "s.bin"
        sample.write_bytes(b"MZ nothing to run")
        stagings: list[dict[str, Any]] = []

        async def scenario() -> tuple[_Kit, str | None]:
            async with _Kit(tmp_path) as kit:
                path = await stage_sample(
                    kit.registry, SERVER, str(sample), sha256="", job_id="job-1", stagings=stagings
                )
                await kit.ask("leave")
                await kit.ask("pid")
                return kit, path

        try:
            kit, path = _bounded(scenario)
        finally:
            forget_job("job-1")

        assert path == "/staged/s.bin"
        held = [tmp_path / f"staged-{pid}" for pid in kit.launches]
        assert len(held) == 2 and all(each.read_bytes() == sample.read_bytes() for each in held)
        assert len(stagings) == 2, "the job's record holds both uploads"

    def test_a_file_the_server_puts_elsewhere_is_used_there(self, tmp_path: Path) -> None:
        sample = tmp_path / "s.bin"
        sample.write_bytes(b"MZ nothing to run")

        async def scenario() -> tuple[str, list[str], str | None, _Kit]:
            async with _Kit(tmp_path) as kit:
                path = await stage_sample(
                    kit.registry, SERVER, str(sample), sha256="", job_id="job-1"
                )
                assert path is not None
                kit.registry.hold_sample_path(SERVER, path)
                await kit.ask("open_program", path=path)
                await kit.ask("leave")
                (tmp_path / "moved").touch()
                said = await kit.ask("names", path=path, others=[path, "/other/file"])
                again = await stage_sample(
                    kit.registry, SERVER, str(sample), sha256="", job_id="job-1"
                )
                return said, kit.opened, again, kit

        try:
            said, opened, again, kit = _bounded(scenario)
        finally:
            forget_job("job-1")

        assert "/elsewhere/s.bin /elsewhere/s.bin /other/file" in said
        assert opened == [
            f"{kit.launches[0]} /staged/s.bin",
            f"{kit.launches[1]} /elsewhere/s.bin",
        ], "the program is opened again where it is now"
        assert again == "/staged/s.bin", "the job goes on naming it as it did"
        assert paths_now("job-1", SERVER) == {}, "forgotten with the job"


class TestWhatTheServerSaysOfItself:
    def test_its_tools_are_listed_again(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[set[str], set[str], str]:
            async with _Kit(tmp_path) as kit:
                handle = kit.registry.still_open()[0]
                before = {tool.name for tool in handle.tools()}
                (tmp_path / "without-leave").touch()
                await kit.ask("leave")
                await kit.ask("pid")
                after = {tool.name: tool for tool in handle.tools()}
                return before, set(after), str(await after["arrived"].ainvoke({}))

        before, after, said = _bounded(scenario)

        assert before - after == {"leave"} and after - before == {"arrived"}
        assert "arrived" in said and "error" not in said

    def test_its_manifest_is_read_again(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[set[str], set[str], list[str], set[str]]:
            async with _Kit(tmp_path) as kit:
                handle = kit.registry.still_open()[0]
                before = {tool.name for tool in handle.tools()}
                (tmp_path / "without-pid").touch()
                await kit.ask("leave")
                await kit.ask("names", path="x")
                after, why = {tool.name for tool in handle.tools()}, handle.withheld_reasons()
                (tmp_path / "no-manifest").touch()
                await kit.ask("leave")
                await kit.ask("names", path="x")
                return before, after, why, {tool.name for tool in handle.tools()}

        before, after, why, without = _bounded(scenario)

        assert before - after == {"pid"}
        assert any("its program is missing" in reason for reason in why)
        assert without == after, "one that answers no manifest leaves the last one standing"


class TestAChildThatHoldsTheOutput:
    @pytest.mark.parametrize("input_too", [True, False])
    def test_the_server_s_end_is_noticed_at_once(
        self, tmp_path: Path, input_too: bool, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def scenario() -> tuple[_Kit, str, float, str]:
            async with _Kit(tmp_path) as kit:
                try:
                    other = asyncio.create_task(kit.ask("slow"))
                    await _until((tmp_path / "slow").exists)
                    began = time.monotonic()
                    failed = await kit.ask("leave_with_a_child", input_too=input_too)
                    waited = await other
                    took = time.monotonic() - began
                    # On Windows the library ends the child with the connection, by its job.
                    child = int((tmp_path / "child").read_text())
                    assert os.name == "nt" or running(child)
                    assert "connects again" in waited
                    return kit, failed, took, await kit.ask("pid")
                finally:
                    with contextlib.suppress(OSError, ValueError):
                        child = int((tmp_path / "child").read_text())
                        os.kill(child, getattr(signal, "SIGKILL", signal.SIGTERM))

        kit, failed, took, after = _bounded(scenario)

        if input_too:  # a child without the input leaves the ping nobody to read it
            assert "a process it started holds its output open" in caplog.text
        assert "the next call to this server connects again" in failed
        assert took < 10, "no call waits out its own time limit"
        assert f"pid {kit.launches[1]}" in after

    def test_the_library_still_keeps_the_process_where_it_is_looked_for(self) -> None:
        async def scenario() -> tuple[bool, bool, int]:
            reads = ["-c", "import sys; sys.stdin.read()"]
            where = stdio_client(StdioServerParameters(command=sys.executable, args=reads))
            async with where:
                process = _process_behind(where)
                assert process is not None
                before = _has_ended(process)
            return before, _has_ended(process), process.pid

        before, after, pid = _bounded(scenario)

        assert (before, after) == (False, True) and not running(pid)

    @pytest.mark.parametrize(
        "frame", [None, SimpleNamespace(f_locals={}), SimpleNamespace(f_locals={"process": 7})]
    )
    def test_a_transport_that_shows_no_process_is_not_watched(self, frame: Any) -> None:
        assert _process_behind(object()) is None
        assert _process_behind(SimpleNamespace(gen=SimpleNamespace(ag_frame=frame))) is None

    def test_a_server_whose_process_is_not_found_is_used_as_before(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("malspark.agents.mcp_client._process_behind", lambda _transport: None)

        async def scenario() -> tuple[str, str, str]:
            async with _Kit(tmp_path) as kit:
                return await kit.ask("pid"), await kit.ask("leave"), await kit.ask("pid")

        before, failed, after = _bounded(scenario)

        assert "pid " in before and "connects again" in failed and "pid " in after


class TestALauncher:
    def test_the_server_it_started_goes_on_with_the_call_it_ended_in(self, tmp_path: Path) -> None:
        def watched() -> bool:
            names = {getattr(task.get_coro(), "__name__", "") for task in asyncio.all_tasks()}
            return "_watch_the_process" in names

        async def scenario() -> tuple[_Kit, str, str]:
            async with _Kit(tmp_path, launcher=LAUNCHER) as kit:
                assert watched()
                waiting = asyncio.create_task(kit.ask("slow"))
                await _until(lambda: not watched())
                (tmp_path / "go-on").touch()
                return kit, await waiting, await kit.ask("pid")

        kit, answer, after = _bounded(scenario)

        assert len(kit.launches) == 1, "it was never attached again"
        assert f"late {kit.launches[0]}" in answer and f"pid {kit.launches[0]}" in after

    @pytest.mark.parametrize(
        ("ping", "serves"),
        [
            ("answered", True),
            ("answered with an error", True),
            ("not answered", False),
            ("not written", False),
        ],
    )
    def test_an_answer_to_a_ping_is_what_says_that_a_server_goes_on(
        self,
        ping: str,
        serves: bool,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        async def send_ping() -> None:
            if ping == "answered with an error":
                raise _said(-32601)
            if ping == "not answered":
                await asyncio.sleep(60)
            if ping == "not written":
                raise BrokenResourceError

        monkeypatch.setattr("malspark.agents.mcp_client._PING_SECONDS", 0.05)
        ended, told = SimpleNamespace(returncode=0), []
        incoming = SimpleNamespace(received=0, ended=False)
        session = SimpleNamespace(
            send_ping=send_ping, _response_streams={1: SimpleNamespace(send_nowait=told.append)}
        )
        toolkit = MCPLangChainToolkit(label=SERVER)

        _bounded(lambda: toolkit._watch_the_process(ended, incoming, session))

        assert incoming.ended is not serves
        assert len(told) == (0 if serves else 1), "a waiting call is answered where it is gone"
        assert ("holds its output open" in caplog.text) is not serves
        assert not any(record.exc_info for record in caplog.records)


class TestWhatWasOpen:
    def test_the_program_is_opened_again_before_the_next_call(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[_Kit, Any]:
            async with _Kit(tmp_path) as kit:
                await kit.ask("open_program", path=PATH)
                await kit.ask("leave")
                await kit.ask("pid")
                return kit, kit.notes.opened_as_current(kit.key)

        kit, noted = _bounded(scenario)

        assert kit.opened == [f"{pid} {PATH}" for pid in kit.launches]
        assert noted is not None and noted[0] == PATH

    def test_a_program_that_does_not_open_leaves_no_note(self, tmp_path: Path) -> None:
        async def scenario() -> tuple[str, Any]:
            async with _Kit(tmp_path) as kit:
                await kit.ask("open_program", path=PATH)
                await kit.ask("leave")
                (tmp_path / "refuse").touch()
                answer = await kit.ask("pid")
                return answer, kit.notes.opened_as_current(kit.key)

        answer, noted = _bounded(scenario)

        assert "pid " in answer, "the call that found the server gone is answered all the same"
        assert noted is None, "nothing says the program is open"

    def test_the_notes_know_the_current_open_and_forget_it_when_told(self) -> None:
        notes = SampleNotes()
        notes.note("s", "/a", "a", "opened", {"analyse": True})
        notes.note("s", "/b", "b", "opened")
        notes.make_current("s", "a")

        assert notes.opened_as_current("s") == ("/a", {"analyse": True})
        assert notes.opened_as_current("other") is None
        notes.nothing_open("s")
        assert notes.opened_as_current("s") is None and notes.get("s", "/b") is None
        assert notes.owns("s", "a"), "it is still closed at the job's end"


def _said(code: int) -> McpError:
    return McpError(ErrorData(code=code, message="Session terminated"))


class TestWhatEndsASession:
    def test_the_library_s_own_word_for_a_session_a_server_no_longer_holds(self) -> None:
        assert _session_unusable(_said(SESSION_TERMINATED))
        assert transport_failure(_said(SESSION_TERMINATED)) is not None

    @pytest.mark.parametrize("code", [-32600, -32602, 408])
    def test_a_server_s_own_error_leaves_the_session_in_use(self, code: int) -> None:
        assert not _session_unusable(_said(code))
