"""The seconds a lost connection took are not the model's: a clock sized by its pace moves by them.

The verdict and each report section run under a clock that says how long the model
needs to answer. What a connection that was gone took moves that clock, up to the
wait's own limit. A limit the operator set for the verdict stays as it is, and a
model that is reached and stays silent moves nothing.

The clock is faked: the event loop's own time, moved on by whatever is waited for.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
import threading
import time
from collections.abc import Callable, Coroutine, Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import openai
import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from malspark.agents import base_agent, judge_agent
from malspark.agents.judge_agent import VERDICT_TIMEOUT_CODE, JudgeAgent
from malspark.core import lost_connection
from malspark.core.lost_connection import ANSWERED
from malspark.core.token_ledger import TokenLedger
from malspark.llm import fallback, transient
from malspark.llm.fallback import FallbackChatModel, restart_models, turn_model
from malspark.llm.transient import (
    TimeLost,
    attach_retry_recorder,
    with_transient_retries,
)
from malspark.reporting import round_clock as round_clock_module
from malspark.reporting.composer import ReportComposer, _HostIdentifiersOut
from tests.unit.agents.test_a_failed_judge_retry_keeps_the_first_bundle import FIRST
from tests.unit.reporting.test_an_empty_cut_is_not_asked_at_the_same_cap import _WHOLE

OUTAGES = [pytest.param(minutes * 60.0, id=f"{minutes} min") for minutes in (5, 10, 20, 27)]
COSTS = [pytest.param(cost, id=f"{cost:g} s a try") for cost in (0.1, 20.0, 60.0)]


class _Loop(asyncio.SelectorEventLoop):
    """A loop whose time is the sum of what it would have waited."""

    def __init__(self) -> None:
        super().__init__()
        self.now = 1000.0
        selector: Any = self._selector  # type: ignore[attr-defined]
        select = selector.select

        def _select(timeout: float | None = None) -> Any:
            ready = select(0)
            if not ready and timeout:
                self.now += timeout
            return ready

        selector.select = _select

    def time(self) -> float:
        return self.now


@pytest.fixture
def loop(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Loop]:
    held = _Loop()
    clock = SimpleNamespace(monotonic=held.time)
    for module in (transient, fallback, lost_connection, round_clock_module):
        monkeypatch.setattr(module, "time", clock)
    now: Any = lost_connection.ConnectionWait.__init__.__kwdefaults__
    monkeypatch.setitem(now, "now", held.time)

    async def _here(coro: Coroutine[Any, Any, Any], wait: float | None, label: str = "") -> Any:
        return await asyncio.wait_for(coro, wait)

    monkeypatch.setattr(judge_agent, "run_on_agent_loop", _here)
    for module in ("composer", "narrative_agent"):
        monkeypatch.setattr(
            f"malspark.reporting.{module}.structured_output_supported_for_llm", lambda _l: False
        )
    try:
        yield held
    finally:
        held.close()


class _Behind(BaseChatModel):
    """A model behind a line that is down from ``began`` to ``back`` on the loop's time."""

    model_name: str = "hosted"
    said: str = "here"
    began: float = 0.0
    back: float = 0.0
    cost: float = 0.1
    thinks: float = 60.0
    silent: bool = False
    asked: int = 0

    @property
    def _llm_type(self) -> str:
        return "behind"

    def _generate(self, *_args: Any, **_kwargs: Any) -> Any:
        raise NotImplementedError

    async def _agenerate(self, *_args: Any, **_kwargs: Any) -> Any:
        self.asked += 1
        now = asyncio.get_running_loop().time
        if self.silent:
            await asyncio.sleep(10_000)
        if not self.began <= now() < self.back:
            # The connection the answer comes on can go while it is written.
            answered = now() + self.thinks
            cut = self.began if now() < self.began < answered else answered
            await asyncio.sleep(cut - now())
            if cut == answered:
                message = AIMessage(content=self.said, response_metadata={"finish_reason": "stop"})
                return ChatResult(generations=[ChatGeneration(message=message)])
        await asyncio.sleep(self.cost)
        request = httpx.Request("POST", "https://models.example.com/v1")
        carried = httpx.ConnectError("failed", request=request)
        carried.__cause__ = OSError(101, "no route")
        exc = openai.APIConnectionError(request=request)
        raise exc from carried


Behind: Any = with_transient_retries(_Behind)


def _ledger(limit: float = 1800) -> TokenLedger:
    ledger = TokenLedger()
    ledger.connection_wait_s = limit
    # The models' address answered an earlier call of the job.
    ledger.note_address(Behind.__name__, ANSWERED)
    return ledger


Asked = Callable[[Any], Coroutine[Any, Any, bool]]


async def _no_clock(model: Any) -> bool:
    """An analyst's turn, a debate's, the narrative's: no time limit by default."""
    restart_models(model, loop_seconds=None)
    return bool((await model.ainvoke("hi")).content)


def _verdict(
    monkeypatch: pytest.MonkeyPatch, *, derived: float, configured: int | None = None
) -> Asked:
    async def _ask(model: Any) -> bool:
        monkeypatch.setattr(judge_agent, "loop_limits", lambda _name: (configured, None))
        judge = JudgeAgent(model)
        monkeypatch.setattr(judge, "_verdict_timeout", lambda *_args, **_kw: derived)
        verdict = await judge.give_verdict(
            {"static": "loader injecting"},
            [],
            evidence_corpus={"evil.example"},
            ledger_ids=["ev_0001"],
            sandbox_report=None,
        )
        return VERDICT_TIMEOUT_CODE not in [row.code for row in verdict.violations]

    return _ask


def _section(seconds: float, *, resize: bool, said: list[str] | None = None) -> Asked:
    async def _ask(model: Any) -> bool:
        composer = ReportComposer(llm=model, section_max_tokens=8192)
        composer._section_timeout = lambda _chars=0: seconds  # type: ignore[method-assign]
        composer._start_the_section_clock(seconds)
        call = composer._invoke(
            [HumanMessage(content="x")], _HostIdentifiersOut, section="host_identifiers"
        )
        wait = [seconds]
        with contextlib.suppress(TimeoutError):
            answer = await composer._waited(call, wait, 0, resize=resize)
            return isinstance(answer, _HostIdentifiersOut)
        if said is not None:
            said.append(f"{wait[0]:.0f}")
        return False

    return _ask


def _model(loop: _Loop, outage: float, cost: float, began: float, **more: Any) -> Any:
    down = loop.now + began
    return Behind(began=down, back=down + outage, cost=cost, **more)


@pytest.mark.parametrize("cost", COSTS)
@pytest.mark.parametrize("outage", OUTAGES)
@pytest.mark.parametrize("began", [0.0, 30.0], ids=["before it is asked", "while it answers"])
def test_a_verdict_outlasts_an_outage(
    outage: float, cost: float, began: float, loop: _Loop, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = _ledger()
    model = _model(loop, outage, cost, began, said=json.dumps(FIRST), thinks=400.0)
    ask = _verdict(monkeypatch, derived=830.0)
    assert loop.run_until_complete(ask(attach_retry_recorder(model, ledger, "judge")))
    assert [row["outcome"] for row in ledger.snapshot()["connection_waits"]] == ["back"]


@pytest.mark.parametrize("cost", COSTS)
@pytest.mark.parametrize("outage", OUTAGES)
@pytest.mark.parametrize(("seconds", "resize"), [(120.0, False), (120.0, True), (1600.0, True)])
def test_a_section_outlasts_an_outage(
    outage: float, cost: float, seconds: float, resize: bool, loop: _Loop
) -> None:
    ledger = _ledger()
    model = _model(loop, outage, cost, 10.0, said=_WHOLE)
    ask = _section(seconds, resize=resize)
    assert loop.run_until_complete(ask(attach_retry_recorder(model, ledger, "reporter")))
    assert [row["outcome"] for row in ledger.snapshot()["connection_waits"]] == ["back"]


@pytest.mark.parametrize("cost", COSTS)
@pytest.mark.parametrize("outage", OUTAGES)
def test_a_call_with_no_clock_outlasts_an_outage(outage: float, cost: float, loop: _Loop) -> None:
    model = _model(loop, outage, cost, 10.0)
    assert loop.run_until_complete(_no_clock(attach_retry_recorder(model, _ledger(), "static")))


@pytest.mark.parametrize(
    ("spacing", "last_try_fails"), [(0, False), (92, True)], ids=["the clock ends it", "a try does"]
)
def test_a_time_the_operator_set_for_the_verdict_is_not_moved(
    spacing: int, last_try_fails: bool, loop: _Loop, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pauses vary by chance: most often the clock ends inside one or inside a try, and
    # now and then the last try fails in the seconds before it does and its error is raised.
    varied = random.Random(spacing)
    for module in (transient, lost_connection):
        monkeypatch.setattr(module, "random", varied)
    began = loop.now
    model = _model(loop, 1200.0, 20.0, 30.0, said=json.dumps(FIRST))
    asked = _verdict(monkeypatch, derived=830.0, configured=600)(
        attach_retry_recorder(model, _ledger(), "judge")
    )
    if last_try_fails:
        with pytest.raises(openai.APIConnectionError):
            loop.run_until_complete(asked)
    else:
        assert not loop.run_until_complete(asked)
    assert 800 <= loop.now - began <= 831


@pytest.mark.parametrize("what", ["verdict", "section"])
def test_a_model_that_stays_silent_moves_no_clock(
    what: str, loop: _Loop, monkeypatch: pytest.MonkeyPatch
) -> None:
    began = loop.now
    ask = (
        _verdict(monkeypatch, derived=830.0) if what == "verdict" else _section(830.0, resize=False)
    )
    model = attach_retry_recorder(Behind(silent=True), _ledger(), "judge")
    assert not loop.run_until_complete(ask(model))
    assert loop.now - began == pytest.approx(830, abs=2)


def test_a_model_that_goes_silent_after_an_outage_has_what_was_left(
    loop: _Loop, monkeypatch: pytest.MonkeyPatch
) -> None:
    began = loop.now
    model = _model(loop, 600.0, 20.0, 30.0, thinks=9_000.0)
    ask = _verdict(monkeypatch, derived=830.0)
    assert not loop.run_until_complete(ask(attach_retry_recorder(model, _ledger(), "judge")))
    assert 1400 < loop.now - began < 830 + 720 + 130


def test_a_clock_moves_by_the_wait_s_limit_at_most(loop: _Loop) -> None:
    began = loop.now
    said: list[str] = []
    model = _model(loop, 1e9, 20.0, 10.0)
    ask = _section(120.0, resize=False, said=said)
    ledger = _ledger(600)
    with contextlib.suppress(openai.APIConnectionError):
        assert not loop.run_until_complete(ask(attach_retry_recorder(model, ledger, "reporter")))
    assert loop.now - began <= 120 + 600 + 1


def test_a_run_that_waits_for_nothing_moves_nothing(loop: _Loop) -> None:
    model = _model(loop, 1e9, 60.0, 10.0)
    ask = _section(120.0, resize=False)
    began = loop.now
    assert not loop.run_until_complete(ask(attach_retry_recorder(model, _ledger(0), "reporter")))
    assert loop.now - began == pytest.approx(120, abs=1)


@pytest.mark.parametrize("what", ["verdict", "section"])
def test_the_first_model_of_a_list_keeps_its_share_of_the_moved_clock(
    what: str, loop: _Loop, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its turn deadline is a share of what is left, not of what an outage used up.

    The second model stays out of reach, so nobody answers where the first one's share is gone.
    """
    said = json.dumps(FIRST) if what == "verdict" else _WHOLE
    models = [_model(loop, gone, 20.0, 30.0, said=said, thinks=250.0) for gone in (1200.0, 1e9)]
    ledger = _ledger()
    listed = attach_retry_recorder(
        FallbackChatModel(models=models, labels=["p0/m0", "p1/m1"], agent="judge"), ledger, "judge"
    )
    answered: list[str] = []
    ainvoke = FallbackChatModel.ainvoke

    async def _noted(self: Any, *args: Any, **kwargs: Any) -> Any:
        answer = await ainvoke(self, *args, **kwargs)
        answered.append(turn_model(answer)[0])
        return answer

    monkeypatch.setattr(FallbackChatModel, "ainvoke", _noted)
    ask = (
        _verdict(monkeypatch, derived=830.0) if what == "verdict" else _section(830.0, resize=False)
    )
    assert loop.run_until_complete(ask(listed))
    assert answered[0] == "p0/m0"


def test_calls_that_wait_together_move_their_clock_once(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(transient, "time", SimpleNamespace(monotonic=lambda: now[0]))
    lost = TimeLost()
    lost.most = 1800
    asked = now[0]
    for pause in (60.0, 90.0):
        # Two calls asked together fail a second later and make the same pause.
        now[0] = asked + 1
        lost.lost(asked, pause)
        lost.lost(asked, pause)
        asked = now[0] + pause
    lost.reached()
    assert lost.seconds() == asked - 100.0 == 152.0


def test_an_agent_loop_that_stands_still_ends_with_the_verdict_s_time() -> None:
    judge = JudgeAgent(attach_retry_recorder(Behind(), _ledger(), "judge"))
    goes_on = threading.Event()
    base_agent._get_agent_loop().call_soon_threadsafe(goes_on.wait, 4)

    async def _asked() -> float:
        began = time.monotonic()
        with pytest.raises(TimeoutError):
            await judge._answer_within(asyncio.sleep(0, "said"), 0.2, None, label="t")
        return time.monotonic() - began

    try:
        assert asyncio.run(_asked()) < 3
    finally:
        # The next test asks the same loop.
        goes_on.set()


def test_a_clock_that_can_move_ends_a_silent_call_on_the_shared_loop() -> None:
    """The real loop and the real time: the wait ends the call, not the cap behind it."""
    judge = JudgeAgent(attach_retry_recorder(Behind(), _ledger(), "judge"))

    async def _both() -> tuple[Any, float]:
        answer = await judge._answer_within(asyncio.sleep(0, "said"), 5.0, None, label="t")
        began = asyncio.get_running_loop().time()
        with pytest.raises(TimeoutError):
            await judge._answer_within(asyncio.sleep(60), 0.2, None, label="t")
        return answer, asyncio.get_running_loop().time() - began

    answer, took = asyncio.run(_both())
    assert answer == "said" and 0.15 < took < 5
