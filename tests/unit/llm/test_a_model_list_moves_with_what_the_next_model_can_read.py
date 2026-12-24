"""What a model list sends the next model, what moves it on, and how long it waits.

A model of another provider is sent the history without the reasoning blocks
it cannot read. An account that cannot pay moves the list on and is not asked
again. A wait the provider asks for is kept where the running loop has the
time, and a limit inside a call is not called the turn's deadline.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from openai import APIStatusError

from malspark.llm import fallback, transient
from malspark.llm.fallback import MODEL_KEY, FallbackChatModel, provider_failure, restart_models


def _status(code: int, body: Any = None, **headers: str) -> APIStatusError:
    request = httpx.Request("POST", "http://127.0.0.1:8080/v1/chat/completions")
    response = httpx.Response(code, request=request, headers=headers)
    return APIStatusError("provider said no", response=response, body=body)


class _Asked(BaseChatModel):
    """Raises or answers from a script and keeps the messages it was sent."""

    script: list[Any]
    seen: list[Any] = []

    @property
    def _llm_type(self) -> str:
        return "asked"

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kw: Any):
        self.seen.append(messages)
        step = self.script[min(len(self.seen), len(self.script)) - 1]
        if isinstance(step, BaseException):
            raise step
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=str(step)))])

    async def _agenerate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kw: Any):
        return self._generate(messages)


def _chain(labels: list[str], *scripts: list[Any]) -> tuple[FallbackChatModel, list[_Asked]]:
    models = [_Asked(script=list(script), seen=[]) for script in scripts]
    return FallbackChatModel(models=models, labels=labels, agent="static"), models


THOUGHT = {"type": "thinking", "thinking": "a plan", "signature": "s"}
CALL = {"type": "tool_use", "id": "c1", "name": "read", "input": {}}


def _history(label: str | None = "one/large", *blocks: dict[str, Any]) -> list[Any]:
    metadata = {MODEL_KEY: label} if label else {}
    return [
        HumanMessage(content="go"),
        AIMessage(
            content=[THOUGHT, *blocks, {"type": "text", "text": "reading"}, CALL],
            tool_calls=[{"name": "read", "args": {}, "id": "c1"}],
            response_metadata=metadata,
        ),
        ToolMessage(content="bytes", tool_call_id="c1"),
    ]


class TestReasoningStaysWithItsWriter:
    @pytest.mark.parametrize("label", ["one/large", None], ids=["named", "unnamed"])
    def test_another_provider_is_sent_the_turn_without_it(self, label: str | None) -> None:
        chain, (_first, second) = _chain(["one/large", "two/small"], [_status(503)], ["said"])
        history = _history(label, {"type": "redacted_thinking", "data": "x"})
        assert chain.invoke(history).content == "said"
        sent = second.seen[0]
        assert [block["type"] for block in sent[1].content] == ["text", "tool_use"]
        assert sent[1].tool_calls == history[1].tool_calls
        assert history[1].content[0] == THOUGHT, "the history keeps what was thought"

    def test_the_async_path_sends_the_same(self) -> None:
        chain, (_first, second) = _chain(["one/large", "two/small"], [_status(503)], ["said"])
        asyncio.run(chain.ainvoke(_history()))
        assert [block["type"] for block in second.seen[0][1].content] == ["text", "tool_use"]

    def test_a_model_of_the_same_provider_is_sent_all_of_it(self) -> None:
        chain, (_first, second) = _chain(["one/large", "one/small"], [_status(503)], ["said"])
        chain.invoke(_history())
        assert second.seen[0][1].content[0] == THOUGHT

    def test_a_list_going_back_to_its_first_model_strips_what_the_second_thought(self) -> None:
        chain, (first, _second) = _chain(["one/large", "two/small"], ["said"], ["never"])
        chain.invoke(_history("two/small"))
        assert [block["type"] for block in first.seen[0][1].content] == ["text", "tool_use"]

    def test_a_history_it_can_read_is_the_same_object(self) -> None:
        chain, _models = _chain(["one/large", "two/small"], ["said"], ["never"])
        history = _history()
        assert chain._readable_by(0, history) is history
        plain = [HumanMessage(content="go"), AIMessage(content="done")]
        assert chain._readable_by(1, plain) is plain


SPENT = [
    _status(402, {"error": {"message": "Insufficient Balance", "type": "unknown_error"}}),
    _status(402, {"type": "error", "error": {"type": "billing_error", "message": "no"}}),
    _status(
        400,
        {
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Your credit balance is too low to access the API.",
            },
        },
    ),
    _status(429, {"code": "insufficient_quota", "message": "You exceeded your current quota"}),
]


class TestAnAccountThatCannotPay:
    @pytest.mark.parametrize("error", SPENT, ids=["402", "billing", "400", "quota"])
    def test_the_list_moves_on_and_says_why(self, error: APIStatusError) -> None:
        reason = provider_failure(error) or ""
        assert "credit or quota" in reason
        assert f"HTTP {error.status_code}" in reason
        chain, (first, second) = _chain(["one/a", "two/b"], [error], ["said"])
        assert chain.invoke([HumanMessage(content="go")]).content == "said"
        assert len(first.seen) == 1

    @pytest.mark.parametrize("error", SPENT, ids=["402", "billing", "400", "quota"])
    def test_the_same_model_is_not_asked_again(self, error: APIStatusError) -> None:
        assert transient.transient_failure(error) is None

    def test_a_bare_402_moves_the_list(self) -> None:
        assert "HTTP 402" in (provider_failure(_status(402)) or "")

    def test_a_rate_limit_is_still_asked_again(self) -> None:
        limited = _status(429, {"code": "rate_limit_exceeded", "message": "slow down"})
        assert transient.transient_failure(limited) == "HTTP 429"

    def test_a_malformed_request_moves_nothing(self) -> None:
        body = {"error": {"type": "invalid_request_error", "message": "temperature"}}
        assert provider_failure(_status(400, body)) is None


class TestAnInnerLimitIsNotTheTurnDeadline:
    def test_the_reason_does_not_name_the_deadline(self) -> None:
        chain, _models = _chain(["one/a", "two/b"], [TimeoutError()], ["said"])
        chain.turn_deadline = 600.0
        answer = asyncio.run(chain.ainvoke([HumanMessage(content="go")]))
        moved = answer.response_metadata[fallback.FALLBACK_KEY]
        assert "timed out" in moved
        assert "turn deadline" not in moved


class TestALongWaitTheProviderAsksFor:
    @staticmethod
    async def _asked(seconds: float | None, after: str, *, noted: bool = True) -> float | None:
        async def _loop() -> float | None:
            if noted:
                restart_models(object(), loop_seconds=seconds)
            return transient.asked_wait(_status(429, **{"retry-after": after}))

        with transient.carrying_loop_clock(None):
            return await asyncio.create_task(_loop())

    @pytest.mark.asyncio
    async def test_it_is_kept_where_the_loop_has_the_time(self) -> None:
        assert await self._asked(600.0, "60") == 60.0

    @pytest.mark.asyncio
    async def test_it_is_not_where_the_loop_ends_first(self) -> None:
        assert await self._asked(61.0, "60") is None

    @pytest.mark.asyncio
    async def test_a_loop_with_no_limit_waits_as_long_as_one_request_may(self) -> None:
        assert await self._asked(None, "600") == 600.0
        assert await self._asked(None, "7200") is None

    @pytest.mark.asyncio
    async def test_nothing_known_of_the_loop_keeps_the_short_limit(self) -> None:
        assert await self._asked(None, "60", noted=False) is None
        assert await self._asked(None, "20", noted=False) == 20.0

    @pytest.mark.asyncio
    async def test_a_short_wait_is_kept_whatever_is_left(self) -> None:
        assert await self._asked(5.0, "20") == 20.0

    @pytest.mark.asyncio
    async def test_a_loop_s_clock_stays_in_its_task(self) -> None:
        with transient.carrying_loop_clock(None):
            await self._asked(600.0, "60")
            assert transient.longest_wait() == transient.MAX_RETRY_AFTER_SECONDS

    @pytest.mark.parametrize(("limit", "low", "high"), [(600, 500, 600), (None, 1800, 1800)])
    def test_an_analyst_s_own_loop_says_how_long_it_has(
        self, limit: int | None, low: int, high: int
    ) -> None:
        """Its loop starts on the calling thread and its turns run on the agents' loop."""
        from malspark.agents import base_agent
        from tests.unit.agents.test_a_loop_has_no_default_limit import TASK, _analyst, _Model

        waits: list[float] = []

        class _Waits(_Model):
            def _generate(self, *args: Any, **kwargs: Any) -> Any:
                waits.append(transient.longest_wait())
                return super()._generate(*args, **kwargs)

        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(base_agent, "loop_limits", lambda *_a, **_k: (limit, None))
            with transient.carrying_loop_clock(None):
                _analyst(_Waits(calls=1, seen=[])).execute_tool_loop(
                    [("system", "s"), ("human", TASK)]
                )
                after = transient.longest_wait()

        assert waits
        assert all(low <= wait <= high for wait in waits), waits
        assert after == transient.MAX_RETRY_AFTER_SECONDS, "the clock ends with its loop"

    @pytest.mark.asyncio
    async def test_a_model_another_follows_is_not_waited_for(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slept: list[float] = []

        async def _sleep(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr(fallback.asyncio, "sleep", _sleep)
        limited = _status(429, **{"retry-after": "60"})
        chain, (first, second) = _chain(["one/a", "two/b"], [limited], [limited, "said"])

        async def _loop() -> Any:
            restart_models(chain, loop_seconds=600.0, share=0.5)
            return await chain.ainvoke([HumanMessage(content="go")])

        answer = await asyncio.create_task(_loop())
        assert answer.content == "said"
        assert (len(first.seen), len(second.seen)) == (1, 2)
        assert slept == [60.0], "only the last model is waited for"


def test_an_abandoned_answer_counts_once_toward_the_agent_s_ceiling() -> None:
    """The agent's ceiling counted the call as it ended; only the job's meter is still owed."""
    from langchain_core.callbacks import BaseCallbackHandler

    noted: list[Any] = []
    charged: list[Any] = []

    class _Ledger:
        def charge_failed_attempt(self, usage: Any, **kwargs: Any) -> None:
            charged.append(usage)

    class _Ceiling(BaseCallbackHandler):
        def note(self, usage: Any, estimated: Any = None) -> None:
            noted.append((usage, estimated))

    model = transient.attach_retry_recorder(_Asked(script=["x"], seen=[]), _Ledger(), "static")
    recorder = transient.recorder_of(model)
    assert recorder is not None
    recorder.ceiling = _Ceiling()
    counted = AIMessage(
        content="late",
        usage_metadata={"input_tokens": 10, "output_tokens": 2, "total_tokens": 12},
    )
    transient.charge_abandoned(model, counted, "hi")
    assert (len(charged), noted) == (1, [])
    transient.charge_abandoned(model, AIMessage(content="late"), "hi")
    assert (len(charged), len(noted)) == (2, 1), "nothing had counted an answer without usage"
