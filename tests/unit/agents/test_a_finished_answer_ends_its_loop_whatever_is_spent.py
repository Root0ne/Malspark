"""A loop that ends on the model's own answer keeps that answer, whatever its clock and cost say.

The stops of a tool loop end its tool phase and have the answer written from
what was gathered. Once the model has written its answer there is no tool phase
left: the answer stands, no salvage is asked for, no cap is reported, and what
the answer cost is counted all the same. Text beside a tool call is a preamble
to the call and no answer.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from malspark.agents.base_agent import TurnPace, is_a_finished_answer, unrun_calls_note
from malspark.agents.judge_agent import JudgeAgent
from malspark.core.config import Settings
from malspark.core.spend import SpendMeter
from malspark.core.token_ledger import TokenLedger
from malspark.llm.generation_rate import model_name_of
from tests.unit.agents.test_the_judge_s_loop_has_the_analysts_stops import USAGE, _Judge, _lookup
from tests.unit.agents.test_the_time_cap_salvages import (
    CLAIM,
    TASK,
    _final_answer_calls,
    _run,
    _SlowModel,
)

CALL = {"name": "strings", "args": {}, "id": "c1"}


class _Finishing(_SlowModel):
    """Two tool turns, then its answer."""

    def _answer(self, messages: Any) -> tuple[float, AIMessage]:
        sent = list(messages)
        turns = sum(1 for message in sent if isinstance(message, AIMessage))
        asked = isinstance(sent[-1], HumanMessage) and TASK not in str(sent[-1].content)
        if turns == 2 and not asked:
            self.calls.append(sent)
            return self.turn, AIMessage(content=CLAIM)
        return super()._answer(messages)


class TestWhatAFinishedAnswerIs:
    def test_text_with_no_tool_call_is_one(self) -> None:
        assert is_a_finished_answer(AIMessage(content="The sample unpacks itself."))
        assert is_a_finished_answer(AIMessage(content=[{"type": "text", "text": "Done."}]))

    @pytest.mark.parametrize(
        "message",
        [
            AIMessage(content="Let me read the strings.", tool_calls=[CALL]),
            AIMessage(
                content="Let me read the strings.",
                invalid_tool_calls=[{"name": "strings", "args": "{", "id": "c1", "error": "cut"}],
            ),
            AIMessage(content=""),
            AIMessage(content="Sorry, need more steps to process this request."),
            ToolMessage(content="an answer", tool_call_id="c1"),
            HumanMessage(content="look at it"),
        ],
        ids=["preamble", "preamble-to-a-broken-call", "empty", "step-limit", "tool", "task"],
    )
    def test_nothing_else_is(self, message: Any) -> None:
        assert not is_a_finished_answer(message)


class TestTheAnalyst:
    def test_an_answer_near_the_time_limit_is_kept_and_no_cap_is_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The time left holds no further turn once the third one, the answer, is in.
        monkeypatch.setattr(
            TurnPace,
            "leaves_no_room_for",
            lambda pace, _left: len(pace.turns.get(pace.current, ())) >= 3,
        )
        model = _Finishing(calls=[], turn=0.0)

        agent, container, answer, _elapsed = _run(model, budget=120)

        assert "only one copy runs" in answer
        assert _final_answer_calls(model) == [], "the answer is not asked for a second time"
        assert len(model.calls) == 3
        assert [row["cap"] for row in agent.drain_budget_records() if row.get("cap")] == []
        assert not [kind for kind, _data in container.events if kind == "stage_ended_at_cap"]

    def test_a_preamble_near_the_time_limit_still_ends_in_the_salvage(self) -> None:
        # Every turn of this model is text beside a tool call.
        model = _SlowModel(calls=[])

        agent, _container, answer, _elapsed = _run(model)

        assert "only one copy runs" in answer
        assert _final_answer_calls(model)
        assert [row["cap"] for row in agent.drain_budget_records()] == ["time"]


class _Answers(_Judge):
    """One lookup, then its reasoning, each turn at the same cost."""

    def _generate(
        self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any
    ) -> ChatResult:
        if self.turns == 0:
            return super()._generate(messages, stop, run_manager, **kwargs)
        self.turns += 1
        turn = AIMessage(content="The analysts agree. agreement 0.5", usage_metadata=USAGE)
        return ChatResult(generations=[ChatGeneration(message=turn)])


class TestTheJudge:
    def test_an_answer_that_reaches_the_spend_ceiling_is_kept_and_its_cost_counted(self) -> None:
        model = _Answers()
        prices = {model_name_of(model): {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 10.0}}
        # Each turn costs 0.02: the first is under the ceiling, the second past it.
        meter = SpendMeter(0.03, prices, table={})
        meter.admit = lambda **k: None  # type: ignore[method-assign]
        counted: list[float] = []
        note_loop = meter.note_loop

        def noting(*args: Any) -> None:
            note_loop(*args)
            counted.append(meter.spent())

        meter.note_loop = noting  # type: ignore[method-assign]
        judge = JudgeAgent(llm=model)
        judge.tools = [_lookup()]
        judge.token_ledger = TokenLedger(spend=meter)
        cfg = Settings(_env_file=None)

        with (
            patch("malspark.agents.base_agent.get_settings", lambda: cfg),
            patch("malspark.agents.judge_agent.get_settings", lambda: cfg),
        ):
            answer = asyncio.run(judge.execute_tool_loop([("system", "s"), ("human", "mediate")]))

        assert "The analysts agree." in answer
        assert model.turns == 2, "no turn asks for the answer again"
        assert [r["cap"] for r in judge.drain_budget_records() if r.get("cap")] == []
        assert counted[-1] == pytest.approx(0.04), "the answer's cost is counted"


class TestWhatTheRecordSaysOfCallsNothingAnswered:
    def test_a_call_that_ran_and_was_stopped_is_told_apart_from_one_never_run(self) -> None:
        assert unrun_calls_note(2, 0) == "2 tool call(s) of the last turn were not run"
        assert unrun_calls_note(1, 1) == "1 tool call(s) were stopped before they answered"
        assert unrun_calls_note(3, 1) == (
            "2 tool call(s) of the last turn were not run and "
            "1 tool call(s) were stopped before they answered"
        )
