"""A call whose time is over counts toward a rest only where the server answers nothing else.

When a call's time is over the server is asked, once, for something it answers
at once: its listing over Ghidra's REST transport, a ping over MCP. A server
that answers is up, so the calls after a heavy one are sent; one that does not
is rested as any server that fails. No server runs and nothing is waited for:
each request is answered, or its time ended, in-process.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from langchain_core.tools import StructuredTool
from mcp.shared.exceptions import McpError
from mcp.types import CONNECTION_CLOSED, ErrorData

from malspark.agents import mcp_client
from malspark.agents.evidence_recorder import EvidenceRecorder, RepeatGuard, record_tools
from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.providers import server_guard
from malspark.providers.server_guard import ServerGuard, guarded_http
from malspark.providers.static.ghidra.http_client import LISTING_PATH, GhidraHTTPClient
from malspark.schemas.evidence import EvidenceCounter
from malspark.tools.errors import SERVER_RESTING, TIMEOUT, error_parts

HEAVY = "decompile_function"
TIMED = [{"name": "timeout", "type": "integer", "source": "query"}]


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _guard(**given: Any) -> tuple[ServerGuard, _Clock]:
    clock = _Clock()
    guard = ServerGuard(
        "code", **{"cooldown_seconds": 60.0, "call_timeout_seconds": 300.0, **given}, clock=clock
    )
    return guard, clock


class _Http:
    """Ghidra's transport: heavy calls run out of their time, the rest are answered."""

    def __init__(self, guard: ServerGuard | None, *, up: bool = True) -> None:
        self.up = up
        self.heavy = True
        self.asked: list[str] = []
        self.on_look: Callable[[], Any] | None = None
        self.client = GhidraHTTPClient(base_url="http://code.invalid", guard=guard)

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.asked.append(path)
        if path == LISTING_PATH and self.on_look is not None:
            await self.on_look()
        if not self.up or (self.heavy and path == f"/{HEAVY}"):
            raise httpx.ReadTimeout("", request=request)
        return httpx.Response(200, text="{}")

    async def call(self, tool: str) -> str:
        if self.client._http is None:
            self.client._http = httpx.AsyncClient(transport=httpx.MockTransport(self._handle))
        return await self.client._call_endpoint(f"/{tool}", "GET", TIMED, {})

    @property
    def looks(self) -> int:
        return self.asked.count(LISTING_PATH)

    def sent(self, tool: str) -> int:
        return self.asked.count(f"/{tool}")


class _Mcp:
    """An MCP session with the same behaviour, its look a ping."""

    def __init__(self, guard: ServerGuard | None, *, up: bool = True) -> None:
        self.up = up
        self.heavy = True
        self.asked: list[str] = []
        self.on_look: Callable[[], Any] | None = None
        self.toolkit = MCPLangChainToolkit(guard=guard)
        self.toolkit.session = self  # type: ignore[assignment]

    async def call_tool(self, name: str, arguments: dict[str, Any], **_: Any) -> Any:
        self.asked.append(name)
        if not self.up or (self.heavy and name == HEAVY):
            raise McpError(ErrorData(code=408, message="Timed out. Waited 330.0 seconds."))
        return SimpleNamespace(isError=False, content=[SimpleNamespace(text="{}")])

    async def send_ping(self) -> None:
        self.asked.append("ping")
        if self.on_look is not None:
            await self.on_look()
        if not self.up:
            raise McpError(ErrorData(code=CONNECTION_CLOSED, message="Connection closed"))

    async def call(self, tool: str) -> str:
        spec = SimpleNamespace(
            name=tool,
            description="",
            inputSchema={"type": "object", "properties": {}, "required": []},
        )
        return str(await self.toolkit._create_langchain_tool(spec).ainvoke({}))

    @property
    def looks(self) -> int:
        return self.asked.count("ping")

    def sent(self, tool: str) -> int:
        return self.asked.count(tool)


BOTH = pytest.mark.parametrize("transport", [_Http, _Mcp], ids=["http", "mcp"])


def _code(answer: str) -> str:
    return (error_parts(answer) or ("", "", None))[0]


@BOTH
def test_heavy_calls_on_a_server_that_answers_do_not_rest_it(transport: Any) -> None:
    guard, _clock = _guard()
    server = transport(guard)

    async def main() -> list[str]:
        return [await server.call(t) for t in (HEAVY, HEAVY, HEAVY, "list_callees")]

    answers = asyncio.run(main())

    assert [_code(a) for a in answers] == [TIMEOUT] * 3 + [""]
    assert server.sent("list_callees") == 1
    # One look for each call whose time was over, none for the one answered.
    assert server.looks == 3
    assert guard.rests_begun == 0


@BOTH
def test_a_server_that_answers_nothing_is_rested_as_before(transport: Any) -> None:
    guard, _clock = _guard()
    server = transport(guard, up=False)

    async def main() -> list[str]:
        return [await server.call(t) for t in (HEAVY, HEAVY, HEAVY, "list_callees")]

    answers = asyncio.run(main())

    assert [_code(a) for a in answers] == [TIMEOUT] * 3 + [SERVER_RESTING]
    assert server.sent("list_callees") == 0
    assert guard.rests_begun == 1
    assert "is up" not in "".join(answers)


@BOTH
def test_a_trial_that_ran_out_of_its_time_on_a_live_server_ends_the_rest(transport: Any) -> None:
    guard, clock = _guard(failures_to_open=1)
    guard.failed("the server did not answer in time")
    clock.now += 61
    server = transport(guard)

    asyncio.run(server.call(HEAVY))

    assert guard.refusal("list_callees") is None
    assert guard.rests_begun == 1


@BOTH
def test_a_server_that_dies_during_the_look_did_not_answer(transport: Any) -> None:
    guard, _clock = _guard(failures_to_open=1)
    server = transport(guard)

    async def dies() -> None:
        server.up = False

    server.on_look = dies
    asyncio.run(server.call(HEAVY))

    assert guard.rests_begun == 1


@BOTH
def test_a_cancel_during_the_look_is_not_held_up_and_leaves_the_time_out_counted(
    transport: Any,
) -> None:
    guard, _clock = _guard(failures_to_open=1)
    server = transport(guard)

    async def main() -> None:
        looking = asyncio.Event()

        async def never() -> None:
            looking.set()
            await asyncio.Event().wait()

        server.on_look = never
        call = asyncio.ensure_future(server.call(HEAVY))
        await looking.wait()
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call

    asyncio.run(main())

    assert guard.rests_begun == 1
    # The look cut short is over: the next call whose time is over makes its own.
    assert asyncio.run(guard.answers_now(_true)) is True


async def _true() -> bool:
    return True


@BOTH
def test_calls_whose_time_is_over_together_share_one_look(transport: Any) -> None:
    guard, _clock = _guard()
    server = transport(guard)

    async def main() -> None:
        async def until_all_wait() -> None:
            while server.sent(HEAVY) < 3:
                await asyncio.sleep(0)
            for _ in range(200):
                await asyncio.sleep(0)

        server.on_look = until_all_wait
        await asyncio.gather(*(server.call(HEAVY) for _ in range(3)))

    asyncio.run(main())

    assert (server.looks, guard.rests_begun) == (1, 0)


def test_two_loops_share_one_look_and_a_look_cut_short_is_made_again() -> None:
    guard, _clock = _guard()
    looking, release = threading.Event(), threading.Event()
    made: list[str] = []
    found: list[bool] = []

    async def first() -> bool:
        made.append("first")
        looking.set()
        while not release.is_set():
            await asyncio.sleep(0.001)
        raise asyncio.CancelledError

    async def second() -> bool:
        made.append("second")
        return True

    def one_loop() -> None:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(_ask(first))

    def other_loop() -> None:
        found.append(asyncio.run(_ask(second)))

    async def _ask(ask: Any) -> bool:
        return await guard.answers_now(ask)

    one = threading.Thread(target=one_loop)
    one.start()
    assert looking.wait(10)
    other = threading.Thread(target=other_loop)
    other.start()
    assert made == ["first"]
    release.set()
    one.join(10)
    other.join(10)
    assert (made, found) == (["first", "second"], [True])


@BOTH
def test_the_answer_says_the_server_is_up_and_what_can_be_done(transport: Any) -> None:
    guard, _clock = _guard()
    answer = json.loads(asyncio.run(transport(guard).call(HEAVY)))

    said = answer["detail"]
    assert "his call was not finished" in said
    assert "the server is up: it answered a short request just after. What was asked for " in said
    assert "can be read in smaller parts where the tools allow it. " in said
    longer = "With timeout=300 the call is waited for up to 330 s."
    assert said.endswith(
        longer if transport is _Http else "One call is given no longer time than that."
    )


@BOTH
def test_the_answer_says_how_many_calls_in_a_row_were_not_finished(transport: Any) -> None:
    guard, _clock = _guard()
    server = transport(guard)

    async def main() -> list[str]:
        said = [await server.call(t) for t in (HEAVY, HEAVY, "list_callees", HEAVY)]
        server.heavy = False
        await server.call(HEAVY)
        server.heavy = True
        return [*said, await server.call(HEAVY)]

    first, second, _other, third, after_an_answer = asyncio.run(main())

    in_a_row = "calls of this tool in a row in this job were not finished in their time. What was"
    assert f"just after; 2 {in_a_row}" in second
    # A call of another tool is not one of the row; one of this tool that is answered ends it.
    assert f"just after; 3 {in_a_row}" in third
    assert "in a row" not in first + after_an_answer
    assert server.sent(HEAVY) == 5


@BOTH
def test_the_growing_count_makes_no_new_answer_of_a_repeated_call(transport: Any) -> None:
    guard, _clock = _guard()
    server, repeats = transport(guard), RepeatGuard()

    async def heavy() -> str:
        return str(await server.call(HEAVY))

    tool = StructuredTool.from_function(coroutine=heavy, name=HEAVY, description=HEAVY)
    recorder = EvidenceRecorder("static", counter=EvidenceCounter())
    recorded = record_tools([tool], recorder, repeats)[0]

    async def main() -> list[str]:
        return [str(await recorded.ainvoke({})) for _ in range(4)]

    _first, second, third, fourth = asyncio.run(main())

    assert "2 calls of this tool in a row" in second and "the same answer" not in second
    assert "has given the same answer 3 times in a row" in third
    assert "4 calls of this tool in a row" in fourth
    assert "has given the same answer 4 times in a row" in fourth
    assert server.sent(HEAVY) == 4


@BOTH
def test_a_look_not_answered_ends_the_row(transport: Any) -> None:
    guard, _clock = _guard()
    server = transport(guard)

    async def main() -> str:
        await server.call(HEAVY)
        server.up = False
        await server.call(HEAVY)
        server.up = True
        return str(await server.call(HEAVY))

    assert "in a row" not in asyncio.run(main())


def test_the_look_on_one_connection_does_not_answer_for_another() -> None:
    guard, _clock = _guard(failures_to_open=1)
    alive, dead = _Mcp(guard), _Mcp(guard, up=False)

    async def main() -> tuple[str, str]:
        looking = asyncio.Event()
        other_done = asyncio.Event()

        async def slow() -> None:
            looking.set()
            await other_done.wait()

        alive.on_look = slow
        first = asyncio.ensure_future(alive.call(HEAVY))
        await looking.wait()
        second = asyncio.ensure_future(dead.call(HEAVY))
        for _ in range(200):
            await asyncio.sleep(0)
        rests.append(guard.rests_begun)
        other_done.set()
        return await first, await second

    rests: list[int] = []
    first, second = asyncio.run(main())

    assert (alive.looks, dead.looks, rests) == (1, 1, [1])
    assert "the server is up" in first
    assert "the server is up" not in second


def test_a_long_running_call_past_its_deadline_ends_the_rest_it_tried() -> None:
    guard, clock = _guard(failures_to_open=1)
    guard.declare({HEAVY: {"long_running": True}})
    guard.failed("the server did not answer in time")
    clock.now += 61

    asyncio.run(_Mcp(guard).call(HEAVY))

    assert guard.refusal("list_callees") is None


def test_a_ping_the_library_answers_for_a_closed_connection_is_no_answer() -> None:
    dead = _Mcp(None, up=False)
    assert asyncio.run(mcp_client._answers_a_ping(dead)) is False


class TestAWalkOutsideALoop:
    def _walk(self, guard: ServerGuard, *, up: bool, look: str = LISTING_PATH) -> list[str]:
        asked: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(request.url.path)
            if not up or request.url.path != LISTING_PATH:
                raise httpx.ReadTimeout("", request=request)
            return httpx.Response(200, text="{}")

        base = "http://code.invalid"
        with httpx.Client(transport=httpx.MockTransport(handler)) as raw:
            http = guarded_http(raw, guard, base, look)
            for _ in range(3):
                with pytest.raises(httpx.ReadTimeout):
                    http.get(f"{base}/get_full_call_graph")
        return asked

    def test_a_request_out_of_its_time_on_a_live_server_does_not_count(self) -> None:
        guard, _clock = _guard()
        assert self._walk(guard, up=True).count(LISTING_PATH) == 3
        assert guard.rests_begun == 0

    def test_one_on_a_server_that_answers_nothing_does(self) -> None:
        guard, _clock = _guard()
        self._walk(guard, up=False)
        assert guard.rests_begun == 1

    def test_with_nothing_to_ask_the_time_out_counts(self) -> None:
        guard, _clock = _guard()
        assert LISTING_PATH not in self._walk(guard, up=True, look="")
        assert guard.rests_begun == 1

    def test_a_look_its_caller_ends_leaves_the_time_out_counted(self) -> None:
        guard, _clock = _guard(failures_to_open=1)

        def ended() -> bool:
            raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt), guard.held("t", ended):
            raise httpx.ReadTimeout("")
        assert guard.rests_begun == 1

    @pytest.mark.parametrize(("held", "found"), [("status", False), ("body", True)])
    def test_an_answer_that_comes_byte_by_byte_does_not_hold_the_look(
        self, held: str, found: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server_guard, "LOOK_SECONDS", 0.5)
        release, over = threading.Event(), threading.Event()

        def wait() -> None:
            release.wait(10)
            over.set()

        def body() -> Any:
            wait()
            yield b"{}"

        def handler(_request: httpx.Request) -> httpx.Response:
            if held == "status":
                wait()
                return httpx.Response(200)
            return httpx.Response(200, content=body())

        with httpx.Client(transport=httpx.MockTransport(handler)) as raw:
            answered = server_guard._answers_http(raw, "http://code.invalid/listing")
            still_held = not over.is_set()
            release.set()

        assert (answered, still_held) == (found, True)
