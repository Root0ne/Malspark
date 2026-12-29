"""A call that states its own time is waited for that long, and only on a server that is up.

The wait is the ordinary one, lengthened to the time the call's own argument
states as far as the server's limit for one call allows. Past the ordinary
wait a call is held only while the server answers something else, so one that
answers nothing costs a call no more than the ordinary wait. A fake server on
the loopback answers here; every wait is scaled down.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from malspark.core.config import MCPBreakerConfig
from malspark.providers.server_guard import ServerGuard
from malspark.providers.static.ghidra import http_client
from malspark.providers.static.ghidra.http_client import GhidraHTTPClient
from malspark.tools.errors import TIMEOUT, error_parts

# The ordinary wait, and the look that ends it: a test that expects an answer
# gives the server at least a second for it.
ORDINARY = 1.5
LOOK = 1.2
TIMED = [
    {"name": "address", "type": "string", "source": "query"},
    {"name": "timeout", "type": "integer", "source": "query"},
]
UNTIMED = [{"name": "functions", "type": "string", "source": "query"}]

Handler = Callable[[str], Awaitable[str | None]]


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_client, "REQUEST_WAIT_SECONDS", ORDINARY, raising=False)
    monkeypatch.setattr(http_client, "LIVENESS_SECONDS", LOOK, raising=False)
    monkeypatch.setattr(http_client, "CALL_TIMEOUT_GRACE_SECONDS", 0.2, raising=False)


def _guard(**given: Any) -> ServerGuard:
    return ServerGuard("ghidra", **{"call_timeout_seconds": 300.0, **given})


def _run(
    answer: Handler,
    calls: list[tuple[str, list[dict[str, str]], dict[str, Any]]],
    guard: ServerGuard | None,
) -> tuple[list[str], list[str]]:
    """What each of ``calls``, made in turn, was answered, and the paths the server was asked for.

    ``answer`` gives a path's body, ``None`` to leave the request unanswered,
    or ``""`` to close the connection on it.
    """
    asked: list[str] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while head := await reader.readuntil(b"\r\n\r\n"):
                path = head.split(b" ", 2)[1].decode().partition("?")[0]
                asked.append(path)
                body = await answer(path)
                if body is None:
                    await asyncio.Event().wait()
                    return
                if not body:
                    return
                sent = str(body).encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(sent) + sent)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def main() -> list[str]:
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        client = GhidraHTTPClient(base_url=f"http://127.0.0.1:{port}", guard=guard)
        client._http = httpx.AsyncClient(timeout=ORDINARY, trust_env=False)
        try:
            # The bound is no measurement: a call held to the time it states
            # (300 s here) would never end inside it.
            async with asyncio.timeout(60):
                return [await client._call_endpoint(p, "GET", defs, a) for p, defs, a in calls]
        finally:
            await client.aclose()
            server.close()

    return asyncio.run(main()), asked


def _detail(answer: str) -> str:
    return str(json.loads(answer)["detail"])


def test_a_call_is_waited_for_the_time_it_states() -> None:
    async def slow(path: str) -> str:
        if path == "/decompile_function":
            await asyncio.sleep(1.5 * ORDINARY)
            return "void f(void) {}"
        return "{}"

    (answer,), asked = _run(slow, [("/decompile_function", TIMED, {"timeout": 180})], _guard())

    assert answer == "void f(void) {}"
    assert "/mcp/schema" in asked


def test_a_call_that_states_no_time_waits_the_ordinary_wait_and_is_told_what_to_ask() -> None:
    async def busy(path: str) -> str | None:
        return "{}" if path == "/mcp/schema" else None

    (answer,), asked = _run(busy, [("/decompile_function", TIMED, {"address": "1"})], _guard())

    assert asked == ["/decompile_function", "/mcp/schema"]
    assert json.loads(answer)["tool_error"] == "request_failed"
    assert _detail(answer).startswith("ReadTimeout: this call was not finished in ")
    assert _detail(answer).endswith("With timeout=300 the call is waited for up to 300.2 s.")
    assert (error_parts(answer) or ("",))[0] == TIMEOUT


def test_a_tool_that_takes_no_time_says_so() -> None:
    async def busy(path: str) -> str | None:
        return "{}" if path == "/mcp/schema" else None

    (answer,), _ = _run(busy, [("/batch_decompile", UNTIMED, {})], _guard())

    assert _detail(answer).endswith("No argument of this tool is known to ask for a longer time.")


def test_the_limit_of_one_call_holds_a_longer_stated_time() -> None:
    async def busy(path: str) -> str | None:
        return "{}" if path == "/mcp/schema" else None

    guard = _guard(call_timeout_seconds=2 * ORDINARY)
    (answer,), _ = _run(busy, [("/decompile_function", TIMED, {"timeout": 300})], guard)

    assert _detail(answer).endswith("One call is given no longer time than that.")


def test_a_server_that_answers_nothing_is_given_up_after_the_ordinary_wait_and_rested() -> None:
    async def silent(path: str) -> None:
        return None

    call = ("/decompile_function", TIMED, {"timeout": 300})
    guard = _guard(failures_to_open=3, cooldown_seconds=600.0)
    answers, asked = _run(silent, [call] * 4, guard)

    assert [_detail(a).partition("; ")[2] for a in answers[:3]] == [
        "a request for its tool list was not answered in time either."
    ] * 3
    assert "resting" in answers[3]
    # One look at the server per call: none was held for a second stretch.
    assert asked == ["/decompile_function", "/mcp/schema"] * 3


def test_a_server_that_stops_answering_under_a_long_call_is_given_up() -> None:
    looks: list[str] = []

    async def stops(path: str) -> str | None:
        if path != "/mcp/schema":
            return None
        looks.append(path)
        return "{}" if len(looks) < 3 else None

    (answer,), _ = _run(stops, [("/decompile_function", TIMED, {"timeout": 300})], _guard())

    assert len(looks) == 3
    assert _detail(answer).endswith(
        "s; a request for its tool list was not answered in time either."
    )


def test_a_look_that_is_refused_at_once_takes_nothing_from_the_ordinary_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(http_client, "REQUEST_WAIT_SECONDS", 5.0)
    monkeypatch.setattr(http_client, "LIVENESS_SECONDS", 4.9)

    async def closes(path: str) -> str:
        if path == "/mcp/schema":
            return ""
        await asyncio.sleep(0.6)
        return "done"

    (answer,), asked = _run(closes, [("/decompile_function", TIMED, {"timeout": 180})], _guard())

    assert answer == "done"
    assert "/mcp/schema" in asked


def test_a_trial_at_work_on_a_server_that_answers_holds_no_other_call_back() -> None:
    guard = _guard(failures_to_open=1, cooldown_seconds=0.0)
    guard.failed("the server did not answer in time")
    held: list[str | None] = []

    async def slow(path: str) -> str:
        if path == "/mcp/schema":
            return "{}"
        held.append(guard.refusal("list_functions"))
        await asyncio.sleep(1.5 * ORDINARY)
        held.append(guard.refusal("list_functions"))
        return "done"

    (answer,), _ = _run(slow, [("/decompile_function", TIMED, {"timeout": 180})], guard)

    assert answer == "done"
    assert "one call has been let through" in str(held[0])
    assert held[1] is None


def test_a_call_its_caller_stops_ends_its_request() -> None:
    async def main() -> bool:
        ended = asyncio.Event()

        async def request() -> httpx.Response:
            try:
                await asyncio.Event().wait()
            finally:
                ended.set()
            raise AssertionError

        client = GhidraHTTPClient(base_url="http://ghidra.invalid")
        held = asyncio.ensure_future(client._while_it_answers(request(), 300.0))
        await asyncio.sleep(0.01)
        held.cancel()
        await asyncio.gather(held, return_exceptions=True)
        return ended.is_set()

    assert asyncio.run(main())


def test_with_no_guard_no_limit_is_known_and_the_ordinary_wait_stands() -> None:
    async def busy(path: str) -> str | None:
        return "{}" if path == "/mcp/schema" else None

    (answer,), asked = _run(busy, [("/decompile_function", TIMED, {"timeout": 300})], None)

    assert asked == ["/decompile_function", "/mcp/schema"][: len(asked)]
    assert "ReadTimeout" in answer


@pytest.mark.parametrize(
    ("param", "value", "seconds"),
    [
        ({"name": "timeout", "type": "integer"}, 90, 90.0),
        ({"name": "timeout_seconds", "type": "integer"}, 90, 90.0),
        ({"name": "timeoutMs", "type": "integer"}, 90_000, 90.0),
        ({"name": "timeout", "type": "integer", "description": "In milliseconds"}, 5000, 5.0),
        ({"name": "timeout", "type": "integer"}, None, 0.0),
        ({"name": "timeout", "type": "integer"}, -1, 0.0),
        ({"name": "timeout", "type": "integer"}, True, 0.0),
        ({"name": "timeout", "type": "integer"}, 10**400, 1e12),
    ],
)
def test_a_call_s_time_is_read_from_the_argument_its_tool_lists(
    param: dict[str, str], value: Any, seconds: float
) -> None:
    asked = http_client.call_time([param], {param["name"]: value}, 300.0)
    assert (asked.argument, asked.stated) == (param["name"], pytest.approx(seconds))


def test_an_argument_that_is_no_number_of_seconds_is_no_time() -> None:
    params = [{"name": "timeout", "type": "string"}, {"name": "timeout_policy", "type": "integer"}]
    assert http_client.call_time(params, {"timeout": "9", "timeout_policy": 9}, 300.0) == (
        http_client.CallTime(limit=300.0)
    )


def test_a_server_with_no_limit_names_none() -> None:
    limit = _guard(call_timeout_seconds=0.0).call_limit("decompile_function")
    assert limit == math.inf
    assert http_client.CallTime("timeout", 90.0, limit).advice() == (
        "With timeout above 91 the call is waited for longer."
    )


@pytest.mark.parametrize("limit", [0.0, 20.0, 30.0, 45.0, 60.0, 300.0, 1000.5])
@pytest.mark.parametrize("stated", [0.0, 5.0, 30.0, 45.0, 60.0, 180.0, 275.0, 299.0, 300.0, 5000.0])
def test_what_may_be_asked_for_is_what_would_be_waited(
    monkeypatch: pytest.MonkeyPatch, stated: float, limit: float
) -> None:
    monkeypatch.setattr(http_client, "REQUEST_WAIT_SECONDS", 60.0)
    monkeypatch.setattr(http_client, "CALL_TIMEOUT_GRACE_SECONDS", 30.0)
    asked = http_client.CallTime("timeout", stated, limit)
    said = re.fullmatch(
        r"With timeout=(\d+) the call is waited for up to (\S+) s\.", asked.advice()
    )
    if said is None:
        assert asked.advice() == "One call is given no longer time than that."
        assert asked.wait() >= http_client.CallTime("timeout", math.floor(limit), limit).wait()
    else:
        longer = http_client.CallTime("timeout", float(said[1]), limit).wait()
        assert float(said[2]) == longer > asked.wait()


def test_a_time_in_milliseconds_is_asked_for_in_them() -> None:
    param = {"name": "timeoutMs", "type": "integer"}
    asked = http_client.call_time([param], {"timeoutMs": 90_000}, 300.0)
    assert asked.advice().startswith("With timeoutMs=300000 the call is waited for")


@pytest.mark.parametrize(
    ("default", "seconds"),
    [
        ("60", 60.0),
        (60, 60.0),
        ("300", 300.0),
        (None, 0.0),
        ("", 0.0),
        ("none", 0.0),
        ("-1", 0.0),
        ("nan", 0.0),
        ("inf", 0.0),
        (True, 0.0),
        ([60], 0.0),
    ],
)
def test_a_tool_s_own_default_time_is_the_time_a_call_that_gives_none_states(
    default: Any, seconds: float
) -> None:
    param = {"name": "timeout", "type": "integer", "default": default}
    assert http_client.call_time([param], {}, 45.0).stated == seconds
    assert http_client.call_time([param], {"timeout": None}, 45.0).stated == seconds
    assert http_client.call_time([param], {"timeout": 20}, 45.0).stated == 20.0
    assert http_client.call_time([param], {"timeout": 0}, 45.0).stated == 0.0


def test_a_default_above_the_limit_is_held_to_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_client, "REQUEST_WAIT_SECONDS", 60.0)
    monkeypatch.setattr(http_client, "CALL_TIMEOUT_GRACE_SECONDS", 30.0)
    param = {"name": "timeout_seconds", "type": "integer", "default": "300"}
    asked = http_client.call_time([param], {}, 120.0)
    assert asked.wait() == 150.0
    assert asked.advice() == "One call is given no longer time than that."


DEFAULTED = [{"name": "timeout", "type": "integer", "source": "query", "default": "60"}]


def test_a_server_s_own_overrun_is_heard_and_is_an_answer() -> None:
    async def overruns(path: str) -> str:
        if path == "/decompile_function":
            await asyncio.sleep(1.5 * ORDINARY)
            return '{"error": "Decompilation timed out"}'
        return "{}"

    guard = _guard(failures_to_open=1, cooldown_seconds=600.0)
    (answer,), _ = _run(overruns, [("/decompile_function", DEFAULTED, {})], guard)

    assert json.loads(answer) == {"error": "Decompilation timed out"}
    assert guard.refusal("decompile_function") is None


def test_a_dead_server_costs_a_call_with_a_default_the_ordinary_wait() -> None:
    async def silent(path: str) -> None:
        return None

    call = ("/decompile_function", DEFAULTED, {})
    guard = _guard(failures_to_open=2, cooldown_seconds=600.0)
    answers, asked = _run(silent, [call] * 3, guard)

    assert "resting" in answers[2]
    assert asked == ["/decompile_function", "/mcp/schema"] * 2


def test_a_client_says_whether_its_server_may_answer_now() -> None:
    client = GhidraHTTPClient(base_url="http://ghidra.invalid", guard=(guard := _guard()))
    assert client.may_answer("decompile_function")
    # A request made before the last answer says nothing of the server now.
    since = time.monotonic()
    client._heard()
    client._not_heard(since - 1.0)
    assert client.may_answer("decompile_function")
    client._not_heard(time.monotonic() + 1.0)
    assert not client.may_answer("decompile_function")
    client._heard()
    assert client.may_answer("decompile_function")
    for _ in range(3):
        guard.failed("the server did not answer in time")
    assert not client.may_answer("decompile_function")


@pytest.mark.parametrize(("looks", "heard"), [(False, False), (True, True)])
def test_a_look_that_is_not_answered_is_kept_until_the_server_answers(
    looks: bool, heard: bool
) -> None:
    async def main() -> bool:
        def answer(request: httpx.Request) -> httpx.Response:
            if not looks:
                raise httpx.ConnectError("refused")
            return httpx.Response(200, json={})

        client = GhidraHTTPClient(base_url="http://ghidra.invalid")
        client._http = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        try:
            assert await client._answers() is looks
            return client.may_answer("decompile_function")
        finally:
            await client.aclose()

    assert asyncio.run(main()) is heard


def test_the_shipped_limit_is_the_one_setting_of_a_call_s_budget() -> None:
    shipped = MCPBreakerConfig().default_call_timeout_seconds
    guard = _guard(call_timeout_seconds=shipped)
    assert guard.call_limit("decompile_function") == shipped
    assert guard.call_timeout("decompile_function") == shipped + 30.0
