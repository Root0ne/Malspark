"""A run outlives a connection that is gone for some minutes.

After its usual attempts a call of a job goes on asking at growing pauses until
the connection is back or its limit is reached. The job's progress says when that
begins and how it ended, the run summary lists it, and a cancel ends it at once.

The servers are the test's own, on the loopback interface, read here as hosted
ones; the pauses are recorded, not slept.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import anthropic
import httpx
import openai
import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import SecretStr

from malspark.analysis.run_summary import RunSummaryBuilder
from malspark.core import cancellation, lost_connection
from malspark.core.config import Settings
from malspark.core.lost_connection import ANSWERED
from malspark.core.token_ledger import SANDBOX_WAITER, TokenLedger
from malspark.llm import fallback, transient
from malspark.llm.fallback import FallbackChatModel, turn_model
from malspark.llm.transient import (
    answered_by,
    answered_within,
    attach_retry_recorder,
    carrying_loop_clock,
    retry_on_connection_error,
    transient_failure,
    with_transient_retries,
)

HOSTED = "https://models.example.com/v1"
LOOPBACK = "http://127.0.0.1:8080/v1"


def _gone(url: str = HOSTED) -> Exception:
    request = httpx.Request("POST", url)
    carried = httpx.ConnectError("failed", request=request)
    carried.__cause__ = socket.gaierror(socket.EAI_NONAME, "not known")
    exc = openai.APIConnectionError(request=request)
    exc.__cause__ = carried
    return exc


def _refused(url: str = LOOPBACK) -> Exception:
    request = httpx.Request("POST", url)
    carried = httpx.ConnectError("failed", request=request)
    carried.__cause__ = ConnectionRefusedError(111, "refused")
    exc = openai.APIConnectionError(request=request)
    exc.__cause__ = carried
    return exc


def _reset(url: str = HOSTED) -> Exception:
    """A connection that was made and broke before an answer was there."""
    request = httpx.Request("POST", url)
    carried = httpx.ReadError("failed", request=request)
    carried.__cause__ = ConnectionResetError(104, "reset")
    exc = openai.APIConnectionError(request=request)
    exc.__cause__ = carried
    return exc


def _status(code: int) -> Exception:
    response = httpx.Response(code, request=httpx.Request("POST", HOSTED))
    return openai.APIStatusError("no", response=response, body=None)


class _Scripted(BaseChatModel):
    """Raises what its script holds, one per request, then answers; repeats the last for ever."""

    model_name: str = "hosted"
    base_url: str = ""
    script: list[Any] = []
    for_ever: bool = False
    asked: int = 0

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **_: Any) -> Any:
        self.asked += 1
        if self.script:
            made = self.script[0] if self.for_ever else self.script.pop(0)
            raise made()
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="here"))])


Model: Any = with_transient_retries(_Scripted)


def _ledger(
    limit: float = 1800, *, answered: bool = True
) -> tuple[TokenLedger, list[dict[str, Any]]]:
    """A job's ledger; ``answered`` where the models' address answered an earlier call."""
    ledger, told = TokenLedger(), list[dict[str, Any]]()
    ledger.connection_wait_s = limit
    if answered:
        attach_retry_recorder(model := Model(), ledger, "triage").invoke("hi")
        assert model.asked == 1
    ledger.on_wait = lambda row: told.append({**row, "phase": "waiting"})
    ledger.on_wait_over = lambda row: told.append({**row, "phase": "over"})
    return ledger, told


@pytest.fixture(params=[False, True], ids=["async", "blocking"])
def ask(request: Any) -> Callable[..., Any]:
    if request.param:
        return lambda model: model.invoke("hi")
    return lambda model: asyncio.run(model.ainvoke("hi"))


@pytest.fixture(autouse=True)
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Every pause of a wait, and no short one either, is made without sleeping."""
    made: list[float] = []

    async def _on_the_loop(seconds: float) -> None:
        made.append(seconds)

    async def _short(_seconds: float) -> None:
        return None

    for module in (transient, fallback):
        monkeypatch.setattr(module, "wait_here", made.append)
        monkeypatch.setattr(module, "wait_on_the_loop", _on_the_loop)
    monkeypatch.setattr(transient.asyncio, "sleep", _short)
    monkeypatch.setattr(transient.time, "sleep", lambda _seconds: None)
    return made


# --------------------------------------------------------------------------
# One model
# --------------------------------------------------------------------------


def test_a_connection_that_comes_back_costs_no_call(ask: Any, pauses: list[float]) -> None:
    ledger, told = _ledger()
    model = attach_retry_recorder(Model(script=[_gone] * 9), ledger, "static")
    assert ask(model).content == "here"
    assert len(pauses) == 7, "two short attempts, then seven tries of the wait"
    assert [(row["phase"], row["agent"], row["model"]) for row in told] == [
        ("waiting", "static", "hosted"),
        ("over", "static", "hosted"),
    ]
    assert "not resolved" in told[0]["reason"] and "1800 s at most" in told[0]["reason"]
    assert told[1]["outcome"] == "back"
    assert told[1]["tries"] == 7
    assert told[1]["waited_s"] == pytest.approx(sum(pauses), abs=0.2)
    snapshot = ledger.snapshot()
    assert len(snapshot["retries"]) == 2, "no row for a try of the wait"
    summary = RunSummaryBuilder(start_time=0.0).set_token_usage(snapshot).build()
    assert summary.to_dict()["connection_waits"] == snapshot["connection_waits"]
    assert "the connection came back" in summary.to_markdown()
    json.dumps(summary.to_dict())


def test_the_limit_ends_it_with_the_failure_it_had(ask: Any, pauses: list[float]) -> None:
    ledger, told = _ledger(120)
    model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "static")
    with pytest.raises(openai.APIConnectionError):
        ask(model)
    assert sum(pauses) == pytest.approx(120, abs=0.5)
    assert [row.get("outcome") for row in told] == [None, "given up"]


def test_zero_is_the_short_retry_alone(ask: Any, pauses: list[float]) -> None:
    ledger, told = _ledger(0)
    model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "static")
    with pytest.raises(openai.APIConnectionError):
        ask(model)
    assert (model.asked, pauses, told) == (3, [], [])
    assert "connection_waits" not in ledger.snapshot()


def test_a_call_nobody_follows_does_not_wait(ask: Any, pauses: list[float]) -> None:
    model = Model(script=[_gone], for_ever=True)
    with pytest.raises(openai.APIConnectionError):
        ask(model)
    assert (model.asked, pauses) == (3, [])


@pytest.mark.parametrize(
    ("made", "asked"),
    [
        (_refused, 3),
        (lambda: _status(503), 3),
        (lambda: _status(401), 1),
        (lambda: TimeoutError("silent"), 1),
    ],
    ids=["a local server not running", "503", "401", "a stall"],
)
def test_every_other_failure_is_as_it_was(
    made: Any, asked: int, ask: Any, pauses: list[float]
) -> None:
    ledger, told = _ledger()
    model = attach_retry_recorder(Model(script=[made], for_ever=True), ledger, "static")
    with pytest.raises(Exception) as raised:  # noqa: PT011 — each its own
        ask(model)
    assert type(raised.value) is type(made())
    assert (model.asked, pauses, told) == (asked, [], [])


def test_a_status_after_the_connection_is_back_has_its_own_attempts(ask: Any) -> None:
    ledger, told = _ledger()
    busy = [lambda: _status(503)] * 2
    model = attach_retry_recorder(Model(script=[_gone] * 4 + busy), ledger, "static")
    assert ask(model).content == "here"
    assert [row.get("outcome") for row in told] == [None, "back"]


def test_a_connection_not_made_in_time_is_a_connection_error_and_a_silent_server_is_not() -> None:
    request = httpx.Request("POST", HOSTED)
    made, silent = anthropic.APITimeoutError(request), anthropic.APITimeoutError(request)
    made.__cause__ = httpx.ConnectTimeout("t", request=request)
    silent.__cause__ = httpx.ReadTimeout("t", request=request)
    assert transient_failure(made) == "connection error"
    assert transient_failure(silent) is None


def test_the_wait_never_outlasts_the_clock_it_is_under(ask: Any, pauses: list[float]) -> None:
    ledger, _told = _ledger()

    def _asked() -> int:
        pauses.clear()
        model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "static")
        with pytest.raises(openai.APIConnectionError):
            ask(model)
        return len(pauses)

    with carrying_loop_clock(time.monotonic() + 3):
        assert _asked() == 0
        # A call after the loop has a wait of its own.
        with answered_by(lambda: float("inf")):
            assert _asked() > 0
    with answered_by(lambda: time.monotonic() + 3):
        assert _asked() == 0


def test_a_wait_uses_the_clock_it_is_under_and_is_told_once(ask: Any, pauses: list[float]) -> None:
    ledger, told = _ledger()
    model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "static")
    with answered_by(lambda: time.monotonic() + 100 - sum(pauses)):
        with pytest.raises(openai.APIConnectionError):
            ask(model)
    assert 100 - lost_connection.FIRST_PAUSE_SECONDS <= sum(pauses) < 100
    assert [row.get("outcome") for row in told] == [None, "given up"]


def test_a_call_held_to_a_time_is_told_of_it() -> None:
    async def _ends() -> float | None:
        return transient._clock_ends()

    ends = asyncio.run(answered_within(_ends(), 50))
    assert ends is not None and 40 < ends - time.monotonic() <= 50
    assert asyncio.run(answered_within(_ends(), None)) is None


def test_the_policy_around_a_model_waits_once(pauses: list[float]) -> None:
    ledger, told = _ledger(60)
    model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "reporter")
    with pytest.raises(openai.APIConnectionError):
        asyncio.run(retry_on_connection_error(lambda: model.ainvoke("hi"), what="section"))
    assert sum(pauses) == pytest.approx(60, abs=0.5)
    assert len(told) == 2


def test_calls_of_one_agent_that_wait_together_are_told_once() -> None:
    ledger, told = _ledger()
    first, second = (ledger.told_of_a_wait(agent="reporter", model="m") for _ in range(2))
    first.began("no route", 1800)
    second.began("no route", 1800)
    first.over("back", 40, 3)
    assert len(told) == 1
    second.over("back", 55, 4)
    assert (told[1]["waited_s"], told[1]["tries"]) == (55, 7)
    assert len(ledger.snapshot()["connection_waits"]) == 1


# --------------------------------------------------------------------------
# Which address is waited for
# --------------------------------------------------------------------------


def _in_vain(ask: Any, ledger: TokenLedger, pauses: list[float], **more: Any) -> int:
    """The seconds a call of a model whose connection stays gone waits, over its three attempts."""
    pauses.clear()
    model = Model(**{"script": [_gone], "for_ever": True, **more})
    with pytest.raises(openai.APIConnectionError):
        ask(attach_retry_recorder(model, ledger, "static"))
    assert model.asked == 3 + len(pauses)
    return round(sum(pauses))


def test_an_address_that_never_answered_in_the_job_is_not_waited_for(
    ask: Any, pauses: list[float]
) -> None:
    # It may be a wrong one: every call fails as fast as it did.
    ledger, told = _ledger(answered=False)
    assert [_in_vain(ask, ledger, pauses) for _call in range(3)] == [0, 0, 0]
    assert told == [] and "connection_waits" not in ledger.snapshot()


@pytest.mark.parametrize("status", [None, 401, 503])
def test_an_address_that_answered_one_call_is_waited_for_by_the_next(
    status: int | None, ask: Any
) -> None:
    ledger, told = _ledger(answered=False)
    first = Model(script=[lambda: _status(status)] if status else [])
    with contextlib.suppress(openai.APIStatusError):
        ask(attach_retry_recorder(first, ledger, "static"))
    # Another agent, asking another model there.
    other = Model(model_name="other", script=[_gone] * 4)
    assert ask(attach_retry_recorder(other, ledger, "judge")).content == "here"
    assert [row.get("outcome") for row in told] == [None, "back"]


def test_a_second_provider_s_first_call_is_waited_for_once(ask: Any, pauses: list[float]) -> None:
    # The run has work to lose, and the line may be gone just now.
    ledger, _told = _ledger(60, answered=False)
    first, second = (f"https://{name}.example.com/v1" for name in ("a", "b"))
    ask(attach_retry_recorder(Model(base_url=first), ledger, "static"))
    assert [_in_vain(ask, ledger, pauses, base_url=second) for _call in range(2)] == [60, 0]
    assert _in_vain(ask, ledger, pauses, base_url=first) == 60


def test_what_the_sandbox_answered_says_nothing_of_a_model_s_address(
    ask: Any, pauses: list[float]
) -> None:
    ledger, _told = _ledger(60, answered=False)
    ledger.note_address(SANDBOX_WAITER, ANSWERED)
    assert _in_vain(ask, ledger, pauses) == 0


def test_a_first_call_whose_connection_was_made_is_waited_for(ask: Any) -> None:
    ledger, told = _ledger(answered=False)
    model = Model(script=[_reset, *[_gone] * 5])
    assert ask(attach_retry_recorder(model, ledger, "static")).content == "here"
    assert [row.get("outcome") for row in told] == [None, "back"]


def test_an_address_that_takes_every_connection_and_answers_none_is_waited_for_once(
    ask: Any, pauses: list[float]
) -> None:
    ledger, _told = _ledger(60, answered=False)
    waited = [_in_vain(ask, ledger, pauses, script=[_reset]) for _call in range(3)]
    assert waited == [60, 0, 0]


def test_a_whole_wait_in_vain_is_the_last_until_the_address_answers(
    ask: Any, pauses: list[float]
) -> None:
    ledger, told = _ledger(60)
    assert [_in_vain(ask, ledger, pauses) for _call in range(3)] == [60, 0, 0]
    assert [row.get("outcome") for row in told] == [None, "given up"]
    assert ask(attach_retry_recorder(Model(script=[_gone] * 2), ledger, "static"))
    assert _in_vain(ask, ledger, pauses) == 60


def test_a_wait_a_call_s_own_clock_ended_is_not_the_last(ask: Any, pauses: list[float]) -> None:
    ledger, _told = _ledger(600)
    with answered_by(lambda: time.monotonic() + 30 - sum(pauses)):
        assert 0 < _in_vain(ask, ledger, pauses) < 30
    assert _in_vain(ask, ledger, pauses) == 600


def test_a_list_waits_where_one_address_answered_and_gives_all_of_them_up(
    ask: Any, pauses: list[float]
) -> None:
    ledger, _told = _ledger(60, answered=False)
    bases = [f"https://{name}.example.com/v1" for name in ("wrong", "a", "b")]

    def _waited() -> int:
        pauses.clear()
        models = [Model(base_url=base, script=[_gone], for_ever=True) for base in bases]
        with pytest.raises(openai.APIConnectionError):
            ask(_list(ledger, *models))
        return round(sum(pauses))

    assert _waited() == 0
    for base in bases[1:]:
        ask(attach_retry_recorder(Model(base_url=base), ledger, "static"))
    assert [_waited(), _waited()] == [60, 0]


# --------------------------------------------------------------------------
# A cancel
# --------------------------------------------------------------------------


@pytest.mark.parametrize("blocking", [False, True])
def test_a_cancel_ends_the_wait_at_once(blocking: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "wait_here", lost_connection.wait_here)
    monkeypatch.setattr(transient, "wait_on_the_loop", lost_connection.wait_on_the_loop)
    ledger, told = _ledger()
    job = cancellation.Cancellation()
    ledger.on_wait = lambda row: threading.Timer(0.1, job.cancel, ["the operator"]).start()
    model = attach_retry_recorder(Model(script=[_gone], for_ever=True), ledger, "static")
    began = time.monotonic()
    with cancellation.bound(job), pytest.raises(cancellation.JobCancelled):
        if blocking:
            model.invoke("hi")
        else:
            asyncio.run(model.ainvoke("hi"))
    assert time.monotonic() - began < lost_connection.FIRST_PAUSE_SECONDS / 2
    assert [row["outcome"] for row in told] == ["stopped"]
    assert model.asked == 3


def test_a_cancel_of_a_list_that_waits_surfaces_as_the_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fallback, "wait_on_the_loop", lost_connection.wait_on_the_loop)
    ledger, _told = _ledger()
    job = cancellation.Cancellation()
    ledger.on_wait = lambda row: threading.Timer(0.1, job.cancel, ["the operator"]).start()
    models = _list(ledger, *(Model(script=[_gone], for_ever=True) for _ in range(2)))
    with cancellation.bound(job), pytest.raises(cancellation.JobCancelled):
        asyncio.run(models.ainvoke("hi"))


# --------------------------------------------------------------------------
# What is told
# --------------------------------------------------------------------------


def test_the_length_told_is_the_one_the_clock_allows(ask: Any) -> None:
    ledger, told = _ledger()
    model = attach_retry_recorder(Model(script=[_gone] * 4), ledger, "static")
    with answered_by(lambda: time.monotonic() + 100):
        ask(model)
    assert told[0]["wait_s"] == pytest.approx(100, abs=2)
    assert " 100 s at most" in told[0]["reason"] or " 99 s at most" in told[0]["reason"]


def test_a_line_that_flaps_is_told_a_bounded_number_of_times(ask: Any) -> None:
    ledger, told = _ledger()
    flaps = [_gone, _gone, _gone, lambda: _status(500)] * 40
    model = attach_retry_recorder(Model(script=flaps), ledger, "static")
    assert ask(model).content == "here"
    rows = ledger.snapshot()["connection_waits"]
    assert len(rows) == 4 and len(told) == 7
    assert [row.get("waits") for row in rows] == [None, None, None, 37]
    assert sum(row["tries"] for row in rows) >= 40
    assert [row["outcome"] for row in rows] == ["back"] * 4
    summary = RunSummaryBuilder(start_time=0.0).set_token_usage(ledger.snapshot()).build()
    assert "37 more waits of the call" in summary.to_markdown()


def test_a_long_wait_after_many_short_ones_is_told_while_it_lasts(ask: Any) -> None:
    ledger, told = _ledger()
    flaps = [_gone, _gone, _gone, lambda: _status(500)] * 5
    model = attach_retry_recorder(Model(script=flaps + [_gone] * 12), ledger, "static")
    assert ask(model).content == "here"
    assert [row["phase"] for row in told] == ["waiting", "over"] * 4 + ["over"]


# --------------------------------------------------------------------------
# A model list
# --------------------------------------------------------------------------


def _list(ledger: TokenLedger, *models: Any) -> Any:
    names = [f"p{at}/m{at}" for at in range(len(models))]
    made = FallbackChatModel(models=list(models), labels=names, agent="static")
    return attach_retry_recorder(made, ledger, "static")


def test_a_model_on_this_machine_answers_and_nothing_is_waited_for(
    ask: Any, pauses: list[float]
) -> None:
    ledger, told = _ledger()
    here = Model(model_name="here")
    answer = ask(_list(ledger, Model(script=[_gone], for_ever=True), here))
    assert turn_model(answer)[0] == "p1/m1"
    assert (pauses, told) == ([], [])


def test_a_list_behind_one_dead_line_waits_as_a_whole_and_starts_at_its_first_model(
    ask: Any, pauses: list[float]
) -> None:
    ledger, told = _ledger()
    first, second = Model(script=[_gone] * 5), Model(script=[_gone], for_ever=True)
    models = _list(ledger, first, second)
    answer = ask(models)
    assert turn_model(answer) == ("p0/m0", ""), "the agent's own model, and no switch"
    assert models.answering == 0
    assert len(pauses) == 3
    assert second.asked == 3 + 2, "asked once a round while the list waits"
    assert [row.get("outcome") for row in told] == [None, "back"]


def test_only_the_models_whose_connection_was_gone_are_asked_again(
    ask: Any, pauses: list[float]
) -> None:
    ledger, _told = _ledger()
    refusing = Model(script=[lambda: _status(402)], for_ever=True)
    stopped = Model(script=[_refused], for_ever=True)
    hosted = Model(script=[_gone] * 4)
    answer = ask(_list(ledger, refusing, hosted, stopped))
    label, why = turn_model(answer)
    assert label == "p1/m1" and why.startswith("p0/m0")
    assert (refusing.asked, stopped.asked, len(pauses)) == (1, 3, 2)


def test_a_list_that_waited_in_vain_is_not_made_to_wait_again(pauses: list[float]) -> None:
    ledger, told = _ledger(60)
    models = _list(ledger, *(Model(script=[_gone], for_ever=True) for _ in range(2)))
    with pytest.raises(openai.APIConnectionError):
        asyncio.run(retry_on_connection_error(lambda: models.ainvoke("hi"), what="section"))
    assert sum(pauses) == pytest.approx(60, abs=0.5)
    assert len(told) == 2


def test_a_model_left_behind_in_its_thread_never_waits(pauses: list[float]) -> None:
    ledger, told = _ledger()
    first = Model(script=[_gone], for_ever=True)
    models = _list(ledger, first, Model())
    models.enter_loop(100, 0.5)
    assert turn_model(models.invoke("hi"))[0] == "p1/m1"
    assert (first.asked, pauses, told) == (3, [], [])


# --------------------------------------------------------------------------
# Over a socket
# --------------------------------------------------------------------------


class _Chat(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 — the handler's own name
        self.rfile.read(int(self.headers.get("content-length") or 0))
        choice = {
            "index": 0,
            "message": {"role": "assistant", "content": "here"},
            "finish_reason": "stop",
        }
        body = json.dumps(
            {
                "id": "1",
                "object": "chat.completion",
                "created": 1,
                "model": "m",
                "choices": [choice],
            }
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def comes_back() -> Iterator[tuple[str, Callable[[], None]]]:
    """An address nothing listens on, and what starts a server there."""
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        port = held.getsockname()[1]
    started: list[ThreadingHTTPServer] = []

    def _start() -> None:
        started.append(ThreadingHTTPServer(("127.0.0.1", port), _Chat))
        started[0].daemon_threads = True
        threading.Thread(target=started[0].serve_forever, daemon=True).start()

    yield f"http://127.0.0.1:{port}/v1", _start
    for server in started:
        server.shutdown()
        server.server_close()


def _breaks_off_once(port: int) -> None:
    """A server that takes one request, answers half of it and is gone."""
    listening = socket.create_server(("127.0.0.1", port))

    def _serve() -> None:
        taken, _peer = listening.accept()
        listening.close()
        with taken:
            taken.recv(65536)
            taken.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 900\r\n\r\n{")

    threading.Thread(target=_serve, daemon=True).start()


@pytest.mark.parametrize("blocking", [False, True])
@pytest.mark.parametrize("before", ["answered", "broke off"])
def test_a_server_that_refuses_and_comes_back_answers(
    before: str,
    blocking: bool,
    comes_back: tuple[str, Callable[[], None]],
    pauses: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malspark.llm.openai_provider import OpenAIProvider

    address, start = comes_back
    monkeypatch.setattr(lost_connection, "on_this_machine", lambda _host: False)
    monkeypatch.setattr(lost_connection, "host_locality", lambda _host: "remote")

    def _paused(seconds: float) -> None:
        pauses.append(seconds)
        if len(pauses) == 2:
            start()

    async def _on_the_loop(seconds: float) -> None:
        _paused(seconds)

    monkeypatch.setattr(transient, "wait_here", _paused)
    monkeypatch.setattr(transient, "wait_on_the_loop", _on_the_loop)
    settings = Settings()
    settings.llm.openai.api_key = SecretStr("k")
    settings.llm.openai.base_url = address
    settings.llm.openai.compat = "standard"
    ledger, told = _ledger(answered=False)
    model = attach_retry_recorder(OpenAIProvider(settings).build_model("m", 0.0), ledger, "static")
    recorder = transient.recorder_of(model)
    assert recorder is not None and recorder.address == address.removesuffix("/v1")
    if before == "answered":
        ledger.note_address(recorder.address, ANSWERED)
    else:
        _breaks_off_once(int(recorder.address.rpartition(":")[2]))
    answer = model.invoke("hi") if blocking else asyncio.run(model.ainvoke("hi"))
    assert answer.content == "here"
    assert len(pauses) == 2
    assert "refused" in told[0]["reason"] and told[1]["outcome"] == "back"


def test_the_setting_reaches_the_job_s_ledger_and_its_events() -> None:
    from malspark.core.container import ServiceContainer

    assert Settings().llm.connection_wait_seconds == 1800
    settings = Settings()
    settings.llm.connection_wait_seconds = 77
    events: list[tuple[str, dict[str, Any]]] = []
    container = ServiceContainer(
        settings, event_sink=lambda kind, data: events.append((kind, data))
    )
    ledger = container.get_token_ledger()
    assert ledger.connection_wait_s == 77
    for agent in ("static", "sandbox"):
        told = ledger.told_of_a_wait(agent=agent)
        told.began("no route", 77)
        told.over("back", 9, 2)
    phases = [(kind, data["agent"], data["phase"]) for kind, data in events]
    assert phases == [
        ("agent_progress", "static", "waiting"),
        ("agent_progress", "static", "analyzing"),
        ("agent_progress", "sandbox", "waiting"),
        ("agent_progress", "sandbox", "done"),
    ]
