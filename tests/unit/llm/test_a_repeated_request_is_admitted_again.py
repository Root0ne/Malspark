"""A request made again after a transient failure is asked of the spend ceiling again.

One admission reserves one worst case. A provider bills what a cut stream had
streamed, so the same request sent three times on one admission could cost
three times what was left. Each repeat takes the call's reservation again,
held to what the failed attempt left, and where that does not pay for it the
failure goes up as it is.

A wait longer than thirty seconds is said to who follows the run, once.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import httpx
import openai
import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from malspark.core.exceptions import AnalystError
from malspark.core.spend import AgentCeilingStop, SpendMeter
from malspark.core.token_ledger import TokenLedger
from malspark.llm import transient
from malspark.llm.fallback import FallbackChatModel
from malspark.llm.generation_rate import model_name_of, note_pieces
from malspark.llm.transient import (
    answer_lost,
    attach_retry_recorder,
    retry_on_connection_error,
    retry_on_connection_error_sync,
    with_transient_retries,
)
from tests.unit.agents.test_a_loop_has_no_default_limit import _analyst, _run
from tests.unit.agents.test_a_loop_turn_is_held_by_the_spend import _Binding

_REQUEST = httpx.Request("POST", "http://127.0.0.1:8080/v1")
CAP = 10_000


def _cut(pieces: int) -> Exception:
    """A stream cut after ``pieces`` generated pieces, or a refused connection for none."""
    failure = openai.APIConnectionError(request=_REQUEST)
    if pieces:
        note_pieces(failure, pieces)
    return failure


def _limited(seconds: str) -> Exception:
    response = httpx.Response(429, request=_REQUEST, headers={"retry-after": seconds})
    return openai.APIStatusError("slow down", response=response, body=None)


class _Cut(BaseChatModel):
    """Streams nine tenths of its cap and is cut, ``cuts`` times, then answers."""

    cuts: int = 99
    share: float = 0.9
    caps: list[Any] = []
    model_name: str = "m"

    @property
    def _llm_type(self) -> str:
        return "cut"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any):
        assert "malspark_admission" not in kwargs, "nothing of the ceiling is sent"
        self.caps.append(kwargs.get("max_tokens"))
        if len(self.caps) <= self.cuts:
            raise _cut(int(self.share * (kwargs.get("max_tokens") or CAP)))
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="said"))])


_Retrying = with_transient_retries(_Cut)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transient, "_wait_for", lambda *_a, **_k: 0.0)


def _meter(ceiling: float, measured: int = 0, name: str = "m") -> SpendMeter:
    """10 USD a million output tokens; ``measured`` is the one answer the job has seen."""
    meter = SpendMeter(
        ceiling, {name: {"input_usd_per_mtok": 0.0, "output_usd_per_mtok": 10.0}}, table={}
    )
    if measured:
        meter.settle({"input_tokens": 0, "output_tokens": measured}, name)
    return meter


def _model(meter: SpendMeter, **fields: Any) -> Any:
    model = _Retrying(caps=[], **fields)
    return attach_retry_recorder(model, TokenLedger(spend=meter), "judge")


@contextlib.contextmanager
def _admitted(meter: SpendMeter, cap: int = CAP) -> Any:
    with meter.held(kind="verdict", model="m", prompt_chars=8, cap_tokens=cap) as held:
        yield {"max_tokens": held or cap}


class TestACutStreamNeverPassesTheCeiling:
    def test_a_repeat_nothing_is_left_for_is_not_made(self) -> None:
        meter = _meter(0.10)
        model = _model(meter)

        with _admitted(meter) as call, pytest.raises(openai.APIConnectionError):
            model.invoke("hi", **call)

        assert model.caps == [CAP]
        assert meter.spent() <= 0.10

    def test_a_repeat_is_held_to_what_the_cut_answer_left(self) -> None:
        meter = _meter(0.11, measured=100)
        model = _model(meter, cuts=1)

        with _admitted(meter) as call:
            assert model.invoke("hi", **call).content == "said"

        assert model.caps[0] == CAP
        assert 100 <= model.caps[1] < 0.2 * CAP
        assert meter.spent() <= 0.11

    @pytest.mark.asyncio
    async def test_a_policy_around_the_call_asks_too(self) -> None:
        meter = _meter(0.10)
        model = _model(meter)

        with _admitted(meter) as call, pytest.raises(openai.APIConnectionError):
            await retry_on_connection_error(lambda: model.ainvoke("hi", **call), what="verdict")

        assert model.caps == [CAP]
        assert meter.spent() <= 0.10

    def test_a_turn_of_a_tool_loop_is_asked_for_again_too(self) -> None:
        class _CutTurn(_Binding):
            def _generate(self, *_a: Any, **kwargs: Any) -> ChatResult:
                self.caps.append(kwargs.get("max_tokens"))
                raise _cut(int(0.9 * (self.caps[-1] or CAP)))

        model = with_transient_retries(_CutTurn)(seen=[], caps=[])
        name = model_name_of(model)
        meter = _meter(0.10, measured=1_000, name=name)
        ledger = TokenLedger(spend=meter)
        attach_retry_recorder(model, ledger, "static")

        with contextlib.suppress(AnalystError):
            _run(_analyst(model, ledger))

        assert model.caps and model.caps[0] < CAP
        assert meter.spent() <= 0.10


def _met_at(attempt: int) -> tuple[Any, AgentCeilingStop]:
    """A request that meets an agent's own ceiling at its ``attempt``-th sending."""
    stop = AgentCeilingStop("nothing is left for it", "reporter")
    made: list[int] = []

    def _call() -> Any:
        made.append(1)
        raise stop if len(made) == attempt else _cut(0)

    return _call, stop


class TestACeilingMetAtTheRepeat:
    @pytest.mark.parametrize(("attempt", "sent"), [(1, False), (2, True)])
    @pytest.mark.parametrize("blocking", [False, True])
    def test_says_whether_the_request_had_been_sent(
        self, attempt: int, sent: bool, blocking: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("malspark.llm.transient._wait_for", lambda *_a: 0.0)
        call, stop = _met_at(attempt)

        async def _awaited() -> Any:
            return call()

        with pytest.raises(AgentCeilingStop):
            if blocking:
                retry_on_connection_error_sync(call)
            else:
                asyncio.run(retry_on_connection_error(_awaited))

        assert answer_lost(stop) == ("nothing is left for it", sent)


class TestARepeatTheMoneyPaysForIsMade:
    def test_a_refused_connection_costs_nothing_and_is_asked_three_times(self) -> None:
        meter = _meter(0.10)
        model = _model(meter, share=0.0)

        with _admitted(meter) as call, pytest.raises(openai.APIConnectionError):
            model.invoke("hi", **call)

        assert model.caps == [CAP] * 3

    def test_a_planned_call_keeps_its_place_in_the_line(self) -> None:
        # 0.25 USD left for a verdict and a report: neither fits above the other's reserve.
        meter = _meter(0.35, measured=10_000)
        meter.plan_tail({"verdict": ("m", 1, 0, 100_000), "report": ("m", 1, 0, 100_000)})
        model = _model(meter, cuts=1, share=0.0)

        with _admitted(meter, cap=100_000) as call:
            assert model.invoke("hi", **call).content == "said"

        first, second = model.caps
        assert abs(first - 12_500) <= 1
        assert abs(second - first) <= 1

    def test_a_call_nobody_admitted_is_asked_again_as_before(self) -> None:
        meter = _meter(0.001)
        model = _model(meter)

        with pytest.raises(openai.APIConnectionError):
            model.invoke("hi", max_tokens=CAP)

        assert model.caps == [CAP] * 3


class _Spends(BaseChatModel):
    """Costs ``usd`` of the meter and is told to wait, then answers."""

    meter: Any = None
    model_name: str = "m"
    tokens: int = 0
    after: str = "1"
    asked: list[int] = []

    @property
    def _llm_type(self) -> str:
        return "spends"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **_: Any):
        self.asked.append(1)
        if len(self.asked) == 1:
            self.meter.settle({"input_tokens": 0, "output_tokens": self.tokens}, "m")
            raise _limited(self.after)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="said"))])


class TestAListThatWaitsForItsModel:
    @pytest.mark.parametrize(("tokens", "asked"), [(0, 2), (9_000, 1)], ids=["paid", "spent"])
    def test_the_wait_ends_in_the_failure_where_nothing_is_left(
        self, tokens: int, asked: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from malspark.llm.context_window import OutputCap, record_built_cap

        monkeypatch.setattr("malspark.llm.fallback.time.sleep", lambda _s: None)
        meter = _meter(0.10)
        model = record_built_cap(
            _Spends(meter=meter, tokens=tokens, asked=[]), OutputCap(CAP, "as built")
        )
        chain = FallbackChatModel(models=[model], labels=["a/m"], agent="x")

        with _admitted(meter) as call:
            if tokens:
                with pytest.raises(openai.APIStatusError):
                    chain.invoke("hi", **call)
            else:
                assert chain.invoke("hi", **call).content == "said"

        assert len(model.asked) == asked


class TestALongWaitIsSaid:
    @staticmethod
    def _heard(ledger: TokenLedger) -> list[dict[str, Any]]:
        heard: list[dict[str, Any]] = []
        ledger.on_wait = heard.append
        return heard

    @pytest.mark.parametrize(("after", "said"), [("120", 1), ("20", 0)], ids=["long", "short"])
    def test_once_with_its_length_and_its_reason(self, after: str, said: int) -> None:
        class _Told(_Cut):
            def _generate(self, *_a: Any, **_k: Any) -> ChatResult:
                self.caps.append(1)
                if len(self.caps) == 1:
                    raise _limited(after)
                return ChatResult(generations=[ChatGeneration(message=AIMessage(content="x"))])

        ledger = TokenLedger()
        heard = self._heard(ledger)
        model = attach_retry_recorder(with_transient_retries(_Told)(caps=[]), ledger, "static")

        with pytest.MonkeyPatch.context() as patched, transient.carrying_loop_clock(None):
            patched.setattr(transient, "_wait_for", lambda exc, _n: transient.asked_wait(exc))
            patched.setattr(transient.time, "sleep", lambda _s: None)
            transient.note_loop_clock(600.0)
            model.invoke("hi")

        assert len(heard) == said
        if said:
            (row,) = heard
            assert (row["agent"], row["model"], row["wait_s"]) == ("static", "m", 120.0)
            assert "HTTP 429" in row["reason"]

    def test_the_last_model_of_a_list_says_it_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def _instant(_seconds: float) -> None:
            return None

        monkeypatch.setattr("malspark.llm.fallback.asyncio.sleep", _instant)
        ledger = TokenLedger()
        heard = self._heard(ledger)
        model = _Spends(meter=_meter(1.0), after="120", asked=[])
        chain = FallbackChatModel(models=[model], labels=["a/m"], agent="static")
        attach_retry_recorder(chain, ledger, "static")

        async def _loop() -> Any:
            transient.note_loop_clock(600.0)
            return await chain.ainvoke("hi")

        assert asyncio.run(_loop()).content == "said"
        assert [row["wait_s"] for row in heard] == [120.0]

    def test_a_job_s_container_puts_it_on_its_feed(self) -> None:
        from malspark.core.config import Settings
        from malspark.core.container import ServiceContainer

        sent: list[tuple[str, dict[str, Any]]] = []
        container = ServiceContainer(
            config=Settings(_env_file=None),
            mock=True,
            event_sink=lambda kind, data: sent.append((kind, data)),
        )
        container.get_token_ledger().tell_wait(
            agent="static", model="m", seconds=120, reason="HTTP 429"
        )
        said = {"agent": "static", "model": "m", "wait_s": 120.0, "reason": "HTTP 429"}
        assert ("agent_progress", {**said, "phase": "waiting"}) in sent
